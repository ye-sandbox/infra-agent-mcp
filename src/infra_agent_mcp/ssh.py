"""SSH ForceCommand transport, local Git bundle helpers, and workstation registry auth."""

from __future__ import annotations

import asyncio
import atexit
import base64
import json
import os
import re
import shutil
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from infra_agent_mcp.openbao import (
    _DEFAULT_GITHUB_RO_PATH,
    _DEFAULT_SSH_CA_MOUNT,
    _DEFAULT_SSH_CA_PRINCIPAL,
    OpenBaoClient,
    OpenBaoError,
    get_default_client,
    read_github_ro_credentials,
)
from infra_agent_mcp.policy import (
    _DOCKER_AUTH_MAX_BYTES,
    _GIT_BUNDLE_MAX_BYTES,
    HostConfig,
    PolicyError,
    validate_identifier,
)
from infra_agent_mcp.redaction import redact_secrets

_SSH_TIMEOUT_S = 60
_SSH_BUILD_TIMEOUT_S = 180
_BUILD_STACK_ACTIONS = ("build", "up-build", "deploy")
_SNAPSHOT_STACK_ACTIONS = ("deploy", "up-build", "pull-up")
_VERIFY_STACK_ACTIONS = ("up", "restart", "pull-up", "up-build", "deploy")
_SNAPSHOT_PVE_GUEST_ACTIONS = ("stop", "reboot")
_REGISTRY_AUTH_ERROR_RE = re.compile(
    r"unauthorized|authentication required|denied|pull access denied",
    re.IGNORECASE,
)
_GITHUB_AUTH_ERROR_RE = re.compile(
    r"error: 40[13]\b|authentication failed|write access to repository not granted|"
    r"bad credentials|repository not found",
    re.IGNORECASE,
)
_CRED_HELPER_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_CRED_TIMEOUT_S = 5.0
_DEFAULT_SSH_CA_TTL = "5m"


@dataclass
class _EphemeralSSHCert:
    tmpdir: Path
    key_path: Path
    cert_path: Path
    expires_at: float
    ttl_s: float
    cache_key: tuple[str, str, str, str]

    def cleanup(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)


_SSH_CA_CERT: _EphemeralSSHCert | None = None
_SSH_CA_LOCK: asyncio.Lock | None = None


def _get_ssh_ca_lock() -> asyncio.Lock:
    global _SSH_CA_LOCK
    if _SSH_CA_LOCK is None:
        _SSH_CA_LOCK = asyncio.Lock()
    return _SSH_CA_LOCK


def reset_ssh_ca_cache() -> None:
    """Wipe and clear any cached ephemeral SSH keypair/certificate."""
    global _SSH_CA_CERT, _SSH_CA_LOCK
    if _SSH_CA_CERT is not None:
        _SSH_CA_CERT.cleanup()
        _SSH_CA_CERT = None
    _SSH_CA_LOCK = None


atexit.register(reset_ssh_ca_cache)


def _create_ephemeral_ssh_dir() -> Path:
    shm = Path("/dev/shm")  # noqa: S108 - tmpfs keeps ephemeral keys off persistent disk; mkdtemp sets 0700
    base = str(shm) if shm.is_dir() and os.access(shm, os.W_OK) else None
    tmpdir = Path(tempfile.mkdtemp(prefix="infra-agent-ssh-", dir=base))
    os.chmod(tmpdir, 0o700)
    return tmpdir


def _write_private_file(path: Path, content: str) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)


def _cert_needs_refresh(cert: _EphemeralSSHCert) -> bool:
    skew = min(60.0, max(5.0, cert.ttl_s * 0.2))
    return time.monotonic() >= (cert.expires_at - skew)


async def get_ssh_ca_identity_args(
    *,
    client: OpenBaoClient | None = None,
) -> list[str]:
    """Return ssh flags for an ephemeral OpenBao-signed cert when INFRA_AGENT_SSH_CA_ROLE is set."""
    global _SSH_CA_CERT
    role = os.environ.get("INFRA_AGENT_SSH_CA_ROLE", "").strip()
    if not role:
        return []
    mount = os.environ.get("INFRA_AGENT_SSH_CA_MOUNT", _DEFAULT_SSH_CA_MOUNT).strip() or _DEFAULT_SSH_CA_MOUNT
    ttl = os.environ.get("INFRA_AGENT_SSH_CA_TTL", _DEFAULT_SSH_CA_TTL).strip() or _DEFAULT_SSH_CA_TTL
    principal = (
        os.environ.get("INFRA_AGENT_SSH_CA_PRINCIPAL", _DEFAULT_SSH_CA_PRINCIPAL).strip()
        or _DEFAULT_SSH_CA_PRINCIPAL
    )
    cache_key = (mount, role, principal, ttl)
    async with _get_ssh_ca_lock():
        existing = _SSH_CA_CERT
        if (
            existing is not None
            and existing.cache_key == cache_key
            and not _cert_needs_refresh(existing)
            and existing.key_path.is_file()
            and existing.cert_path.is_file()
        ):
            return [
                "-i",
                str(existing.key_path),
                "-o",
                f"CertificateFile={existing.cert_path}",
                "-o",
                "IdentitiesOnly=yes",
            ]
        if existing is not None:
            existing.cleanup()
            _SSH_CA_CERT = None

        active_client = client if client is not None else get_default_client(required=True)
        if active_client is None:
            raise OpenBaoError("OpenBao client is required for ephemeral SSH CA signing.")
        tmpdir = _create_ephemeral_ssh_dir()
        key_path = tmpdir / "id_ed25519"
        pub_path = tmpdir / "id_ed25519.pub"
        cert_path = tmpdir / "id_ed25519-cert.pub"
        try:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "ssh-keygen",
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "infra-agent-mcp-ephemeral",
                    "-f",
                    str(key_path),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
            except FileNotFoundError as exc:
                raise RuntimeError(
                    "'ssh-keygen' executable not found on the MCP server host; install openssh-client."
                ) from exc
            _, err_b = await asyncio.wait_for(proc.communicate(), timeout=_CRED_TIMEOUT_S)
            if proc.returncode != 0:
                detail = err_b.decode("utf-8", errors="replace").strip()
                raise RuntimeError(f"Failed to generate ephemeral SSH key: {redact_secrets(detail)}")
            os.chmod(key_path, 0o600)
            pubkey = pub_path.read_text(encoding="utf-8").strip()
            # INVARIANT: Only the ephemeral public key is sent to OpenBao; private key stays in tmpfs.
            signed = await active_client.sign_ssh_public_key(
                pubkey,
                mount=mount,
                role=role,
                valid_principals=principal,
                ttl=ttl,
            )
            _write_private_file(cert_path, signed.signed_key)
        except Exception:
            shutil.rmtree(tmpdir, ignore_errors=True)
            raise

        _SSH_CA_CERT = _EphemeralSSHCert(
            tmpdir=tmpdir,
            key_path=key_path,
            cert_path=cert_path,
            expires_at=time.monotonic() + signed.ttl_s,
            ttl_s=signed.ttl_s,
            cache_key=cache_key,
        )
        return [
            "-i",
            str(key_path),
            "-o",
            f"CertificateFile={cert_path}",
            "-o",
            "IdentitiesOnly=yes",
        ]


class CredCmdFn(Protocol):
    """Protocol for local credential lookup callbacks."""

    async def __call__(
        self,
        cmd: list[str],
        *,
        stdin_text: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> str | None: ...


class LsRemoteFn(Protocol):
    """Protocol for local git ls-remote callbacks."""

    async def __call__(self, repo_url: str, ref: str = "HEAD") -> str | None: ...


def max_output_chars() -> int:
    """Return configured output character limit (INFRA_AGENT_MAX_OUTPUT_CHARS, default 32000)."""
    try:
        return max(1, int(os.environ.get("INFRA_AGENT_MAX_OUTPUT_CHARS", "32000")))
    except ValueError:
        return 32000


def truncate_output(text: str, keep_tail: bool = False) -> str:
    """Truncate text to max_output_chars, preserving tail for chronological logs."""
    limit = max_output_chars()
    if len(text) <= limit:
        return text
    omitted = len(text) - limit
    note = f"[output truncated: {omitted} of {len(text)} chars omitted]"
    # INVARIANT: log output is chronological, so the newest lines (the tail) carry the
    # diagnostic signal; non-log output (vitals, triage) keeps the head.
    if keep_tail:
        return f"{note}\n{text[-limit:]}"
    return f"{text[:limit]}\n{note}"


def encode_basic_auth(username: str, secret: str) -> str:
    """Encode Docker basic-auth credentials as base64(username:secret)."""
    return base64.b64encode(f"{username}:{secret}".encode()).decode("ascii")


async def run_local_cred_cmd(
    cmd: list[str],
    *,
    stdin_text: str | None = None,
    extra_env: dict[str, str] | None = None,
    timeout_s: float = _CRED_TIMEOUT_S,
) -> str | None:
    """Run a local credential lookup CLI without prompting; return stdout or None."""
    env = {**os.environ, **(extra_env or {})}
    stdin_mode = asyncio.subprocess.PIPE if stdin_text is not None else asyncio.subprocess.DEVNULL
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=stdin_mode,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
    except FileNotFoundError:
        return None
    payload = stdin_text.encode("utf-8") if stdin_text is not None else None
    try:
        out_b, _ = await asyncio.wait_for(proc.communicate(payload), timeout=timeout_s)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return None
    if proc.returncode != 0:
        return None
    text = out_b.decode("utf-8", errors="replace").strip()
    return text or None


async def query_docker_credential_helper(
    helper: str,
    registry: str,
    *,
    cred_cmd_fn: CredCmdFn | None = None,
) -> tuple[str, str] | None:
    """Query `docker-credential-<helper> get` for (username, secret)."""
    if not _CRED_HELPER_RE.match(helper):
        return None
    runner = cred_cmd_fn or run_local_cred_cmd
    raw = await runner([f"docker-credential-{helper}", "get"], stdin_text=f"{registry}\n")
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    user, secret = parsed.get("Username"), parsed.get("Secret")
    if isinstance(user, str) and isinstance(secret, str) and user and secret:
        return user, secret
    return None


async def load_docker_config_auths(
    *,
    cred_cmd_fn: CredCmdFn | None = None,
) -> dict[str, dict[str, str]]:
    """Read inline auths and credential-helper entries from workstation Docker config."""
    cfg_dir = os.environ.get("DOCKER_CONFIG", "").strip()
    cfg_path = Path(cfg_dir) / "config.json" if cfg_dir else Path.home() / ".docker" / "config.json"
    if not cfg_path.is_file():
        return {}
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}

    auths: dict[str, dict[str, str]] = {}
    raw_auths = data.get("auths") if isinstance(data.get("auths"), dict) else {}
    for reg, entry in raw_auths.items():
        if isinstance(reg, str) and isinstance(entry, dict):
            token = entry.get("auth")
            if isinstance(token, str) and token:
                auths[reg] = {"auth": token}

    cred_helpers = data.get("credHelpers") if isinstance(data.get("credHelpers"), dict) else {}
    creds_store = data.get("credsStore") if isinstance(data.get("credsStore"), str) else ""
    targets: dict[str, str] = {}
    for reg, helper in cred_helpers.items():
        if isinstance(reg, str) and isinstance(helper, str) and helper and reg not in auths:
            targets[reg] = helper
    if creds_store:
        for reg in list(raw_auths) + ["ghcr.io"]:
            if isinstance(reg, str) and reg not in auths and reg not in targets:
                targets[reg] = creds_store

    for reg, helper in targets.items():
        creds = await query_docker_credential_helper(helper, reg, cred_cmd_fn=cred_cmd_fn)
        if creds is not None:
            auths[reg] = {"auth": encode_basic_auth(*creds)}
    return auths


async def resolve_workstation_registry_auth(
    *,
    cred_cmd_fn: CredCmdFn | None = None,
    max_bytes: int = _DOCKER_AUTH_MAX_BYTES,
) -> str | None:
    """Resolve minimal ephemeral Docker config JSON from OpenBao or workstation credentials."""
    if os.environ.get("INFRA_AGENT_REGISTRY_AUTH", "").strip() == "0":
        return None
    runner = cred_cmd_fn or run_local_cred_cmd
    auths = await load_docker_config_auths(cred_cmd_fn=runner)
    # INVARIANT: Prefer short-lived/centralized OpenBao secret/infra/github/ro over local
    # workstation Docker config or `gh auth token`; fall back gracefully when unavailable.
    bao_github = await read_github_ro_credentials()
    if bao_github is not None:
        auths["ghcr.io"] = {"auth": encode_basic_auth(*bao_github)}
    if "ghcr.io" not in auths:
        gh_token = await runner(
            ["gh", "auth", "token"], extra_env={"GH_PROMPT_DISABLED": "1"}
        )
        if gh_token:
            auths["ghcr.io"] = {"auth": encode_basic_auth("x-access-token", gh_token)}
    if not auths:
        return None
    payload = json.dumps({"auths": auths}, separators=(",", ":"))
    if len(payload.encode("utf-8")) > max_bytes:
        if "ghcr.io" in auths:
            payload = json.dumps({"auths": {"ghcr.io": auths["ghcr.io"]}}, separators=(",", ":"))
        if len(payload.encode("utf-8")) > max_bytes:
            return None
    return payload


async def run_remote(
    host: HostConfig,
    remote_cmd: str,
    keep_tail: bool = False,
    stdin_data: str | bytes | None = None,
    timeout_s: float | None = None,
) -> str:
    """Execute a ForceCommand-restricted command on host over hardened SSH."""
    effective_timeout = _SSH_TIMEOUT_S if timeout_s is None else timeout_s
    # INVARIANT: BatchMode=yes and ClearAllForwardings=yes prevent interactive prompts and tunneling.
    ca_args = await get_ssh_ca_identity_args()
    cmd = [
        "ssh",
        "-T",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "BatchMode=yes",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
        *ca_args,
        host.ssh_host,
        remote_cmd,
    ]
    stdin_arg = asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=stdin_arg,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            "'ssh' executable not found on the MCP server host; install openssh-client."
        ) from exc
    payload: bytes | None = None
    if isinstance(stdin_data, str):
        payload = stdin_data.encode("utf-8")
    elif stdin_data is not None:
        payload = stdin_data
    try:
        comm = proc.communicate(payload) if payload is not None else proc.communicate()
        out_b, err_b = await asyncio.wait_for(comm, timeout=effective_timeout)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise RuntimeError(
            f"Timed out after {effective_timeout}s running '{remote_cmd}' on '{host.name}'. "
            "Check host reachability (host_vitals) or retry with fewer lines."
        ) from exc
    stdout = out_b.decode("utf-8", errors="replace")
    stderr = err_b.decode("utf-8", errors="replace")
    combined = stdout
    if stderr:
        combined = f"{combined}\n[stderr]\n{stderr}".strip()
    safe = truncate_output(redact_secrets(combined), keep_tail)
    if proc.returncode != 0:
        raise RuntimeError(f"Remote command failed (exit {proc.returncode}): {safe}")
    return safe


def _inject_git_github_header(env: dict[str, str], username: str, token: str) -> None:
    """Inject an in-memory HTTP basic-auth extraheader scoped strictly to https://github.com/."""
    raw_count = env.get("GIT_CONFIG_COUNT", "").strip()
    try:
        idx = int(raw_count) if raw_count else 0
    except ValueError:
        idx = 0
    env["GIT_CONFIG_COUNT"] = str(idx + 1)
    env[f"GIT_CONFIG_KEY_{idx}"] = "http.https://github.com/.extraheader"
    env[f"GIT_CONFIG_VALUE_{idx}"] = f"AUTHORIZATION: basic {encode_basic_auth(username, token)}"


async def run_local_git(*args: str, timeout_s: float | None = None) -> str:
    """Run git locally with non-interactive auth (OpenBao GitHub RO in-memory when applicable)."""
    effective_timeout = _SSH_BUILD_TIMEOUT_S if timeout_s is None else timeout_s
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_SSH_COMMAND": "ssh -o BatchMode=yes",
    }
    injected_token = ""
    # INVARIANT: Only query/inject OpenBao GitHub credentials when targeting github.com over HTTPS,
    # keeping tokens purely in child process env (never in argv, URLs, or ~/.gitconfig).
    if any(arg.startswith("https://github.com/") for arg in args):
        bao_github = await read_github_ro_credentials()
        if bao_github is not None:
            username, injected_token = bao_github
            _inject_git_github_header(env, username, injected_token)
    try:
        proc = await asyncio.create_subprocess_exec(
            "git",
            *args,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("'git' executable not found on the MCP server host.") from exc
    try:
        out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=effective_timeout)
    except TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise RuntimeError(
            f"Local git command timed out after {effective_timeout}s: git {args[0]}"
        ) from exc
    stdout = out_b.decode("utf-8", errors="replace")
    stderr = err_b.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        detail = redact_secrets((stderr or stdout).strip())
        if injected_token:
            detail = detail.replace(injected_token, "[REDACTED_TOKEN]")
            # INVARIANT: Name the OpenBao credential source on auth errors without exposing its
            # value or falling back silently, so operators know workstation git auth was overridden.
            if _GITHUB_AUTH_ERROR_RE.search(detail):
                detail = (
                    f"{detail} [auth source: OpenBao '{_DEFAULT_GITHUB_RO_PATH}' — "
                    "verify token expiration, org resource owner, and 'Contents: Read-only' "
                    "repo access in OpenBao; workstation git credentials are not used as "
                    "fallback when this secret is set.]"
                )
        raise RuntimeError(f"Local git command failed (exit {proc.returncode}): {detail}")
    return stdout


async def create_local_git_bundle(
    repo_url: str,
    branch: str = "main",
    *,
    timeout_s: float | None = None,
    max_bytes: int = _GIT_BUNDLE_MAX_BYTES,
) -> bytes:
    """Fetch repo_url locally into a temporary bare repo and package refs/heads/<branch>."""
    validate_identifier(branch, "branch")
    if (
        not repo_url
        or any(c.isspace() for c in repo_url)
        or "\x00" in repo_url
        or repo_url.startswith("-")
    ):
        raise PolicyError(
            "Invalid repo_url: must be non-empty without whitespace, NUL bytes, or leading '-'."
        )
    with tempfile.TemporaryDirectory() as tmp:
        clone_dir = Path(tmp) / "repo.git"
        bundle_path = Path(tmp) / "repo.bundle"
        await run_local_git(
            "clone",
            "--bare",
            "--single-branch",
            "--branch",
            branch,
            "--",
            repo_url,
            str(clone_dir),
            timeout_s=timeout_s,
        )
        await run_local_git(
            "-C",
            str(clone_dir),
            "bundle",
            "create",
            str(bundle_path),
            "HEAD",
            f"refs/heads/{branch}",
            timeout_s=timeout_s,
        )
        bundle_bytes = bundle_path.read_bytes()
    if not bundle_bytes:
        raise RuntimeError("Created git bundle is empty.")
    if len(bundle_bytes) > max_bytes:
        raise PolicyError(
            f"Git bundle is {len(bundle_bytes)} bytes, exceeding the {max_bytes}-byte limit."
        )
    return bundle_bytes


async def local_git_ls_remote(
    repo_url: str,
    ref: str = "HEAD",
    *,
    timeout_s: float = _SSH_TIMEOUT_S,
) -> str | None:
    """Resolve a remote git ref SHA locally; returns None if ls-remote fails."""
    try:
        out = await run_local_git("ls-remote", "--", repo_url, ref, timeout_s=timeout_s)
    except RuntimeError:
        return None
    for line in out.splitlines():
        parts = line.split()
        if parts:
            return parts[0]
    return None


async def resolve_no_auth_git_updates(
    cfg: HostConfig,
    tsv: str,
    *,
    ls_remote_fn: LsRemoteFn | None = None,
) -> str:
    """Resolve no-auth(<short_sha>) rows locally when host.stack_repos has the stack's repo_url."""
    if not cfg.stack_repos:
        return tsv
    lines = tsv.splitlines()
    rows: list[list[str] | str] = []
    pending: list[tuple[list[str], str, str]] = []
    for line in lines:
        cols = line.split("\t")
        if (
            len(cols) == 5
            and cols[0] in cfg.stack_repos
            and cols[2].startswith("no-auth(")
            and cols[2].endswith(")")
        ):
            local_sha = cols[2][8:-1]
            if local_sha:
                pending.append((cols, cols[0], local_sha))
        rows.append(cols if len(cols) == 5 else line)
    if not pending:
        return tsv

    resolver = ls_remote_fn or local_git_ls_remote
    shas = await asyncio.gather(
        *(resolver(cfg.stack_repos[stack]) for _, stack, _ in pending)
    )
    for (cols, _, local_sha), remote_full in zip(pending, shas, strict=True):
        if not remote_full:
            continue
        remote_sha = remote_full[: len(local_sha)]
        if local_sha == remote_sha:
            cols[2] = "synced"
            if cols[4] in ("git-no-auth", "git-err"):
                cols[4] = "ok"
        else:
            cols[2] = f"behind({local_sha}->{remote_sha})"
            if cols[4] in ("git-no-auth", "git-err", "update-image", "registry-err", "ok"):
                cols[4] = "update-git"
    resolved = "\n".join("\t".join(r) if isinstance(r, list) else r for r in rows)
    return f"{resolved}\n" if tsv.endswith("\n") else resolved
