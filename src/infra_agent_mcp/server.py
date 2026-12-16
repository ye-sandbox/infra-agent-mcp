"""FastMCP server exposing typed, least-privilege infrastructure tools over SSH ForceCommand."""

from __future__ import annotations

import asyncio
import base64
import functools
import inspect
import json
import os
import re
import tempfile
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Literal, ParamSpec, TypeVar
from urllib.parse import unquote

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from infra_agent_mcp.audit import (
    AuditStatus,
    record_audit_event,
    resolve_audit_log_path,
    summarize_audit,
)
from infra_agent_mcp.parsers import (
    TriageSummary,
    latest_recent_agent_snapshot,
    parse_pve_snapshots,
    parse_stack_updates_tsv,
    parse_triage_output,
)
from infra_agent_mcp.policy import (
    _DOCKER_AUTH_MAX_BYTES,
    _ENV_FILE_MAX_BYTES,
    _GIT_BUNDLE_MAX_BYTES,
    HostConfig,
    PolicyError,
    check_docker_prune,
    check_journal_vacuum,
    check_os_security_upgrade,
    check_pve_guest_action,
    check_pve_notes_set,
    check_pve_snapshot_action,
    check_pve_snapshot_gc,
    check_self_update,
    check_stack_apply,
    check_stack_bootstrap,
    check_stack_env_set,
    check_stack_rollback,
    check_stack_sync,
    check_unit_restart,
    get_operation_mode,
    load_hosts,
    redact_secrets,
    register_bootstrapped_stack,
    validate_identifier,
    validate_log_grep,
    validate_since,
    validate_vmid,
)

INSTRUCTIONS = """\
Infrastructure tools over restricted SSH. Recommended flow:
1. list_hosts: discover hosts, tiers, and the stacks/units each one allows.
2. fleet_triage / host_vitals / service_triage: diagnose CPU, RAM, disk, failing containers and units.
3. unit_status / service_logs / stack_logs: inspect logs (optional since/errors_only/grep filters).
4. fleet_updates / stack_updates / stack_plan: batch drift/update checks or compose config validation.
5. stack_sync / stack_apply / unit_restart / docker_prune: mutate only when needed.

Tiers:
- operational: stack_apply, unit_restart and docker_prune allowed on allowlisted stacks/units.
- critical: same, but mutations require confirm=True (only after stack_plan / logs review).
- sensitive: read-only; all mutations are refused.
Global mode (INFRA_AGENT_MODE): observer (read-only), supervised (always confirm=True),
standard (default), autonomous (auto-registers bootstrapped stacks).
When confirm=True is required, PolicyError includes a structured `CHANGE_REQUEST: {...}` JSON payload.
Errors list the valid options; correct the call instead of retrying unchanged.
"""

mcp = FastMCP("infra-agent-mcp", instructions=INSTRUCTIONS)

_READ = ToolAnnotations(readOnlyHint=True)
_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False)

_P = ParamSpec("_P")
_R = TypeVar("_R")


def _audited_tool(
    annotations: ToolAnnotations,
) -> Callable[[Callable[_P, Awaitable[_R]]], Callable[_P, Awaitable[_R]]]:
    """Register an async MCP tool and record metadata-only audit events."""

    def decorator(fn: Callable[_P, Awaitable[_R]]) -> Callable[_P, Awaitable[_R]]:
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        async def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            raw_host = bound.arguments.get("host")
            raw_hosts = bound.arguments.get("hosts")
            if isinstance(raw_host, str) and raw_host:
                host_name = raw_host
            elif isinstance(raw_hosts, (list, tuple)) and raw_hosts:
                host_name = ",".join(str(h) for h in raw_hosts)
            elif "hosts" in bound.arguments:
                host_name = "fleet"
            else:
                host_name = "-"
            start = time.monotonic()
            status: AuditStatus = "ok"
            output_chars = 0
            try:
                result = await fn(*args, **kwargs)
                output_chars = (
                    len(result)
                    if isinstance(result, str)
                    else len(json.dumps(result, default=str))
                )
                return result
            except PolicyError:
                status = "denied"
                raise
            except Exception:
                status = "error"
                raise
            finally:
                duration_ms = int((time.monotonic() - start) * 1000)
                record_audit_event(
                    resolve_audit_log_path(_DEFAULT_CONFIG),
                    tool=fn.__name__,
                    host=host_name,
                    status=status,
                    duration_ms=duration_ms,
                    output_chars=output_chars,
                )

        mcp.tool(annotations=annotations)(wrapper)
        return wrapper

    return decorator

_DEFAULT_CONFIG = Path(os.environ.get("INFRA_AGENT_HOSTS", "hosts.yaml"))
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
_CRED_HELPER_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_CRED_TIMEOUT_S = 5.0


def _encode_basic_auth(username: str, secret: str) -> str:
    """Encode Docker basic-auth credentials as base64(username:secret)."""
    return base64.b64encode(f"{username}:{secret}".encode()).decode("ascii")


async def _run_local_cred_cmd(
    cmd: list[str],
    *,
    stdin_text: str | None = None,
    extra_env: dict[str, str] | None = None,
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
        out_b, _ = await asyncio.wait_for(proc.communicate(payload), timeout=_CRED_TIMEOUT_S)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return None
    if proc.returncode != 0:
        return None
    text = out_b.decode("utf-8", errors="replace").strip()
    return text or None


async def _query_docker_credential_helper(helper: str, registry: str) -> tuple[str, str] | None:
    """Query `docker-credential-<helper> get` for (username, secret)."""
    if not _CRED_HELPER_RE.match(helper):
        return None
    raw = await _run_local_cred_cmd([f"docker-credential-{helper}", "get"], stdin_text=f"{registry}\n")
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


async def _load_docker_config_auths() -> dict[str, dict[str, str]]:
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
        creds = await _query_docker_credential_helper(helper, reg)
        if creds is not None:
            auths[reg] = {"auth": _encode_basic_auth(*creds)}
    return auths


async def _resolve_workstation_registry_auth() -> str | None:
    """Resolve minimal ephemeral Docker config JSON from workstation credentials, or None."""
    if os.environ.get("INFRA_AGENT_REGISTRY_AUTH", "").strip() == "0":
        return None
    auths = await _load_docker_config_auths()
    if "ghcr.io" not in auths:
        gh_token = await _run_local_cred_cmd(
            ["gh", "auth", "token"], extra_env={"GH_PROMPT_DISABLED": "1"}
        )
        if gh_token:
            auths["ghcr.io"] = {"auth": _encode_basic_auth("x-access-token", gh_token)}
    if not auths:
        return None
    payload = json.dumps({"auths": auths}, separators=(",", ":"))
    if len(payload.encode("utf-8")) > _DOCKER_AUTH_MAX_BYTES:
        if "ghcr.io" in auths:
            payload = json.dumps({"auths": {"ghcr.io": auths["ghcr.io"]}}, separators=(",", ":"))
        if len(payload.encode("utf-8")) > _DOCKER_AUTH_MAX_BYTES:
            return None
    return payload


def _max_output_chars() -> int:
    try:
        return max(1, int(os.environ.get("INFRA_AGENT_MAX_OUTPUT_CHARS", "32000")))
    except ValueError:
        return 32000


def _truncate(text: str, keep_tail: bool = False) -> str:
    limit = _max_output_chars()
    if len(text) <= limit:
        return text
    omitted = len(text) - limit
    note = f"[output truncated: {omitted} of {len(text)} chars omitted]"
    # INVARIANT: log output is chronological, so the newest lines (the tail) carry the
    # diagnostic signal; non-log output (vitals, triage) keeps the head.
    if keep_tail:
        return f"{note}\n{text[-limit:]}"
    return f"{text[:limit]}\n{note}"


def _get_host(host_name: str) -> HostConfig:
    hosts = load_hosts(_DEFAULT_CONFIG)
    if host_name not in hosts:
        raise PolicyError(
            f"Unknown host '{host_name}'. Configured: {', '.join(sorted(hosts))}"
        )
    return hosts[host_name]


async def _require_recent_agent_snapshot(
    pve_cfg: HostConfig,
    vmid: int,
    max_age_hours: float,
    action_label: str,
) -> None:
    """Fail closed with PolicyError unless an `agent-*` snapshot exists within max_age_hours."""
    raw = await _run_remote(pve_cfg, f"pve-snapshot-list {vmid}")
    snapshots = parse_pve_snapshots(raw)
    recent = latest_recent_agent_snapshot(
        snapshots,
        max_age_hours=max_age_hours,
        tz_name=pve_cfg.timezone,
    )
    if recent is None:
        raise PolicyError(
            f"{action_label} requires a recent 'agent-*' snapshot on PVE host '{pve_cfg.name}' "
            f"VMID {vmid} (within {max_age_hours:g}h). Create one first via "
            f"pve_snapshot_action(host='{pve_cfg.name}', vmid={vmid}, action='create', "
            "name='agent-pre-mutate')."
        )


def _resolve_guest_snapshot_max_age(
    pve_host_name: str,
    vmid: int,
    default_hours: float,
) -> float:
    """Use a matching guest host's snapshot_max_age_hours if configured, else PVE host default."""
    for h in load_hosts(_DEFAULT_CONFIG).values():
        if h.pve_host == pve_host_name and h.pve_vmid == vmid:
            return h.snapshot_max_age_hours
    return default_hours


def _resolve_target_hosts(hosts_arg: list[str] | None) -> list[HostConfig]:
    """Resolve and validate an optional list of host aliases against hosts.yaml."""
    all_hosts = load_hosts(_DEFAULT_CONFIG)
    if not all_hosts:
        raise PolicyError("No hosts configured.")
    if not hosts_arg:
        return list(all_hosts.values())
    selected: list[HostConfig] = []
    for name in dict.fromkeys(hosts_arg):
        if name not in all_hosts:
            raise PolicyError(
                f"Unknown host '{name}'. Configured: {', '.join(sorted(all_hosts))}"
            )
        selected.append(all_hosts[name])
    return selected


async def _run_remote(
    host: HostConfig,
    remote_cmd: str,
    keep_tail: bool = False,
    stdin_data: str | bytes | None = None,
    timeout_s: float | None = None,
) -> str:
    effective_timeout = _SSH_TIMEOUT_S if timeout_s is None else timeout_s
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
    safe = _truncate(redact_secrets(combined), keep_tail)
    if proc.returncode != 0:
        raise RuntimeError(f"Remote command failed (exit {proc.returncode}): {safe}")
    return safe


async def _run_local_git(*args: str, timeout_s: float | None = None) -> str:
    """Run git locally with non-interactive auth using workstation credentials."""
    effective_timeout = _SSH_BUILD_TIMEOUT_S if timeout_s is None else timeout_s
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_SSH_COMMAND": "ssh -o BatchMode=yes",
    }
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
        raise RuntimeError(f"Local git command failed (exit {proc.returncode}): {detail}")
    return stdout


async def _create_local_git_bundle(repo_url: str, branch: str = "main") -> bytes:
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
        await _run_local_git(
            "clone",
            "--bare",
            "--single-branch",
            "--branch",
            branch,
            "--",
            repo_url,
            str(clone_dir),
        )
        await _run_local_git(
            "-C",
            str(clone_dir),
            "bundle",
            "create",
            str(bundle_path),
            "HEAD",
            f"refs/heads/{branch}",
        )
        bundle_bytes = bundle_path.read_bytes()
    if not bundle_bytes:
        raise RuntimeError("Created git bundle is empty.")
    if len(bundle_bytes) > _GIT_BUNDLE_MAX_BYTES:
        raise PolicyError(
            f"Git bundle is {len(bundle_bytes)} bytes, exceeding the {_GIT_BUNDLE_MAX_BYTES}-byte limit."
        )
    return bundle_bytes


async def _local_git_ls_remote(repo_url: str, ref: str = "HEAD") -> str | None:
    """Resolve a remote git ref SHA locally; returns None if ls-remote fails."""
    try:
        out = await _run_local_git("ls-remote", "--", repo_url, ref, timeout_s=_SSH_TIMEOUT_S)
    except RuntimeError:
        return None
    for line in out.splitlines():
        parts = line.split()
        if parts:
            return parts[0]
    return None


async def _resolve_no_auth_git_updates(cfg: HostConfig, tsv: str) -> str:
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

    shas = await asyncio.gather(
        *(_local_git_ls_remote(cfg.stack_repos[stack]) for _, stack, _ in pending)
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


def _require_stack(cfg: HostConfig, stack: str) -> None:
    validate_identifier(stack, "stack")
    if stack not in cfg.allowed_stacks:
        allowed = ", ".join(cfg.allowed_stacks) or "none configured"
        raise PolicyError(
            f"Stack '{stack}' is not in allowed_stacks for host '{cfg.name}' (allowed: {allowed})."
        )


@_audited_tool(annotations=_READ)
async def list_hosts() -> list[dict[str, object]]:
    """List configured infrastructure hosts, their permission tiers, operation mode and allowlists."""
    mode = get_operation_mode()
    hosts = load_hosts(_DEFAULT_CONFIG)
    return [
        {
            "name": h.name,
            "tier": h.tier,
            "operation_mode": mode,
            "allowed_stacks": list(h.allowed_stacks),
            "allowed_units": list(h.allowed_units),
            "allowed_containers": list(h.allowed_containers),
            "containers_scope": "allowlist" if h.allowed_containers else "any",
            "restart_units": list(h.restart_units),
            "allowed_vmids": list(h.allowed_vmids),
            "allowed_stack_roots": list(h.allowed_stack_roots),
            "allowed_repo_prefixes": list(h.allowed_repo_prefixes),
            "stack_repos": dict(h.stack_repos),
            "role": h.role,
            "tags": list(h.tags),
        }
        for h in hosts.values()
    ]


@_audited_tool(annotations=_READ)
async def host_vitals(host: str) -> str:
    """Check uptime, CPU count, RAM, disk and Docker disk usage on a host."""
    return await _run_remote(_get_host(host), "vitals")


@_audited_tool(annotations=_READ)
async def os_updates(host: str) -> str:
    """Check pending apt upgrades, reboot-required status, and needrestart summary (read-only)."""
    return await _run_remote(_get_host(host), "os-updates")


@_audited_tool(annotations=_READ)
async def service_triage(host: str, verbose: bool = False) -> str:
    """Triage a host: failing Docker containers (if installed), failed units/timers, recent OOM kills.

    By default summarizes running containers as a count to save tokens; pass verbose=True to list them.
    """
    cmd = "triage verbose" if verbose else "triage"
    return await _run_remote(_get_host(host), cmd)


def _format_triage_issues(host_name: str, summary: TriageSummary, verbose: bool) -> list[str]:
    """Format only non-empty failure sections (plus running list if verbose=True) for a host."""
    blocks: list[str] = []
    sections = (
        ("failed_containers", summary.failed_containers),
        ("unhealthy_containers", summary.unhealthy_containers),
        ("failed_units", summary.failed_units),
        ("failed_timers", summary.failed_timers),
        ("oom_kills_24h", summary.oom_kills),
    )
    for label, lines in sections:
        if lines:
            blocks.append(f"[{label}]")
            blocks.extend(lines)
    if verbose and summary.running_lines:
        blocks.append("[running_containers]")
        blocks.extend(summary.running_lines)
    if not blocks:
        return []
    return [f"=== {host_name} ===", *blocks]


@_audited_tool(annotations=_READ)
async def fleet_triage(hosts: list[str] | None = None, verbose: bool = False) -> str:
    """Triage all configured hosts (or a selected subset) in parallel as a compact TSV + issue details.

    Healthy hosts produce only one TSV row (omitting verbose systemctl/OOM boilerplate) to save tokens.
    """
    targets = _resolve_target_hosts(hosts)
    cmd = "triage verbose" if verbose else "triage"
    results = await asyncio.gather(
        *(_run_remote(cfg, cmd) for cfg in targets),
        return_exceptions=True,
    )

    rows = ["HOST\tTIER\tFAILED_CT\tUNHEALTHY\tRUNNING\tFAILED_UNITS\tFAILED_TIMERS\tOOM_24H\tSTATUS"]
    details: list[str] = []
    for cfg, res in zip(targets, results, strict=True):
        if isinstance(res, BaseException):
            err = " ".join(redact_secrets(str(res)).splitlines())[:240]
            rows.append(f"{cfg.name}\t{cfg.tier}\t-\t-\t-\t-\t-\t-\terror")
            details.extend([f"=== {cfg.name} (error) ===", err])
            continue
        summary = parse_triage_output(res)
        status = "ok" if summary.is_healthy else "degraded"
        rows.append(
            f"{cfg.name}\t{cfg.tier}\t{len(summary.failed_containers)}\t"
            f"{len(summary.unhealthy_containers)}\t{summary.running_count}\t"
            f"{len(summary.failed_units)}\t{len(summary.failed_timers)}\t"
            f"{len(summary.oom_kills)}\t{status}"
        )
        details.extend(_format_triage_issues(cfg.name, summary, verbose))

    output = "\n".join(rows)
    if details:
        output = f"{output}\n\n" + "\n".join(details)
    return _truncate(redact_secrets(output))


@_audited_tool(annotations=_READ)
async def pve_status(host: str) -> str:
    """Proxmox VE overview: VMs (`qm list`), LXC (`pct list`), storage (`pvesm status`), ZFS health."""
    return await _run_remote(_get_host(host), "pve-status")


@_audited_tool(annotations=_READ)
async def pve_template_list(host: str, storage: str = "") -> str:
    """List Proxmox VM templates (`qm`) and ISO/cloud-image/template storage contents (`pvesm`)."""
    cfg = _get_host(host)
    if storage:
        validate_identifier(storage, "storage")
        return await _run_remote(cfg, f"pve-template-list {storage}")
    return await _run_remote(cfg, "pve-template-list")


@_audited_tool(annotations=_READ)
async def pve_snapshot_list(host: str, vmid: int) -> str:
    """List Proxmox snapshots (`qm/pct listsnapshot`) for a VM or LXC container."""
    cfg = _get_host(host)
    validate_vmid(vmid)
    return await _run_remote(cfg, f"pve-snapshot-list {vmid}")


@_audited_tool(annotations=_READ)
async def pve_notes_get(host: str, vmid: int) -> str:
    """Read Proxmox guest notes (`description` from `qm/pct config`), URL-decoded and redacted."""
    cfg = _get_host(host)
    validate_vmid(vmid)
    raw = await _run_remote(cfg, f"pve-notes-get {vmid}")
    # INVARIANT: Proxmox stores description percent-encoded (e.g. %0A, %3D);
    # decode before redacting so encoded key=value secrets are still masked.
    return _truncate(redact_secrets(unquote(raw.rstrip("\r\n"))))


@_audited_tool(annotations=_READ)
async def host_network(host: str, include_firewall: bool = False) -> str:
    """Network exposure overview: listening sockets (`ss -tulpn`), ufw and fail2ban status.

    Pass include_firewall=True to also dump `nft list ruleset` and `iptables -S` (capped at 200 lines).
    """
    cmd = "network-status firewall" if include_firewall else "network-status"
    return await _run_remote(_get_host(host), cmd)


def _format_log_cmd(base_cmd: str, since: str, errors_only: bool, grep: str) -> str:
    """Validate and append optional remote log filter tokens onto a base log command."""
    parts = [base_cmd]
    clean_since = validate_since(since)
    clean_grep = validate_log_grep(grep)
    if clean_since:
        parts.append(f"since={clean_since}")
    if errors_only:
        parts.append("errors=1")
    if clean_grep:
        parts.append(f"grep={clean_grep}")
    return " ".join(parts)


@_audited_tool(annotations=_READ)
async def service_logs(
    host: str,
    target: str,
    source: Literal["docker", "journal"] = "docker",
    lines: int = 50,
    since: str = "",
    errors_only: bool = False,
    grep: str = "",
) -> str:
    """Fetch bounded, secret-redacted logs from a Docker container or systemd unit.

    Optional filters reduce token usage before returning output:
    - since: relative duration like '15m', '1h', '24h', '7d'
    - errors_only: keep only error/warn/panic/exception/oom lines
    - grep: case-insensitive fixed-string token (e.g. '502', 'timeout', '/api')
    """
    cfg = _get_host(host)
    validate_identifier(target, "target")
    bounded = max(1, min(lines, 500))
    if source == "journal":
        if target not in cfg.allowed_units:
            allowed = ", ".join(cfg.allowed_units) or "none configured"
            raise PolicyError(
                f"Unit '{target}' not in allowed_units for host '{cfg.name}' (allowed: {allowed})."
            )
        cmd = _format_log_cmd(f"journal {target} {bounded}", since, errors_only, grep)
        return await _run_remote(cfg, cmd, keep_tail=True)
    if cfg.allowed_containers and target not in cfg.allowed_containers:
        raise PolicyError(
            f"Container '{target}' not in allowed_containers for host '{cfg.name}' "
            f"(allowed: {', '.join(cfg.allowed_containers)})."
        )
    cmd = _format_log_cmd(f"docker-logs {target} {bounded}", since, errors_only, grep)
    return await _run_remote(cfg, cmd, keep_tail=True)


@_audited_tool(annotations=_READ)
async def unit_status(host: str, unit: str) -> str:
    """Show `systemctl status` (state, PID, memory, last exit) for an allowlisted systemd unit."""
    cfg = _get_host(host)
    validate_identifier(unit, "unit")
    if unit not in cfg.allowed_units:
        allowed = ", ".join(cfg.allowed_units) or "none configured"
        raise PolicyError(
            f"Unit '{unit}' not in allowed_units for host '{cfg.name}' (allowed: {allowed})."
        )
    return await _run_remote(cfg, f"unit-status {unit}")


@_audited_tool(annotations=_READ)
async def stack_logs(
    host: str,
    stack: str,
    lines: int = 100,
    since: str = "",
    errors_only: bool = False,
    grep: str = "",
) -> str:
    """Fetch recent, secret-redacted `docker compose logs` for an allowlisted stack.

    Optional filters (since, errors_only, grep) filter remotely to minimize token usage.
    """
    cfg = _get_host(host)
    _require_stack(cfg, stack)
    bounded = max(1, min(lines, 500))
    cmd = _format_log_cmd(f"stack-logs {stack} {bounded}", since, errors_only, grep)
    return await _run_remote(cfg, cmd, keep_tail=True)


@_audited_tool(annotations=_READ)
async def stack_plan(host: str, stack: str) -> str:
    """Validate Docker Compose config and inspect git/container state without mutating."""
    cfg = _get_host(host)
    _require_stack(cfg, stack)
    return await _run_remote(cfg, f"stack-plan {stack}")


async def _run_stack_updates_for_host(cfg: HostConfig, check_registry: bool) -> str:
    """Validate allowed_stacks and execute stack-updates (plus local no-auth resolution) for one host."""
    for stack in cfg.allowed_stacks:
        validate_identifier(stack, "stack")
    mode = "registry" if check_registry else "offline"
    timeout_s = _SSH_BUILD_TIMEOUT_S if check_registry else _SSH_TIMEOUT_S
    raw = await _run_remote(
        cfg,
        f"stack-updates {mode} {' '.join(cfg.allowed_stacks)}",
        timeout_s=timeout_s,
    )
    return await _resolve_no_auth_git_updates(cfg, raw)


@_audited_tool(annotations=_READ)
async def stack_updates(host: str, check_registry: bool = False) -> str:
    """Check batch git/image drift and container sync across all allowlisted stacks on a host.

    Returns a compact TSV table (STACK, RUNNING, GIT, IMAGE, STATUS).
    - check_registry=False (default, 60s timeout): offline image comparison + git ls-remote.
    - check_registry=True (180s timeout): also runs `docker compose pull --dry-run` per stack.
    """
    cfg = _get_host(host)
    if not cfg.allowed_stacks:
        raise PolicyError(f"No allowed_stacks configured for host '{cfg.name}'.")
    return await _run_stack_updates_for_host(cfg, check_registry)


@_audited_tool(annotations=_READ)
async def fleet_updates(hosts: list[str] | None = None, check_registry: bool = False) -> str:
    """Check git/image drift and container sync across all fleet hosts with allowed_stacks in parallel.

    Returns one consolidated TSV table (HOST, STACK, RUNNING, GIT, IMAGE, STATUS).
    """
    selected = _resolve_target_hosts(hosts)
    if hosts:
        targets = selected
    else:
        targets = [cfg for cfg in selected if cfg.allowed_stacks]
    if not targets:
        raise PolicyError("No allowed_stacks configured on any target host.")
    for cfg in targets:
        for stack in cfg.allowed_stacks:
            validate_identifier(stack, "stack")

    with_stacks = [cfg for cfg in targets if cfg.allowed_stacks]
    results = await asyncio.gather(
        *(_run_stack_updates_for_host(cfg, check_registry) for cfg in with_stacks),
        return_exceptions=True,
    )
    by_host = dict(zip([cfg.name for cfg in with_stacks], results, strict=True))

    lines = ["HOST\tSTACK\tRUNNING\tGIT\tIMAGE\tSTATUS"]
    for cfg in targets:
        if not cfg.allowed_stacks:
            lines.append(f"{cfg.name}\t-\t-\t-\t-\tno-stacks")
            continue
        res = by_host[cfg.name]
        if isinstance(res, BaseException):
            err = " ".join(redact_secrets(str(res)).splitlines())[:200]
            lines.append(f"{cfg.name}\t-\t-\t-\t-\terror: {err}")
            continue
        parsed_rows = parse_stack_updates_tsv(res)
        if not parsed_rows:
            lines.append(f"{cfg.name}\t-\t-\t-\t-\tempty")
            continue
        for row in parsed_rows:
            lines.append(
                f"{cfg.name}\t{row['stack']}\t{row['running']}\t"
                f"{row['git']}\t{row['image']}\t{row['status']}"
            )
    return _truncate(redact_secrets("\n".join(lines)))


def _parse_stack_updates_row(output: str, stack: str) -> tuple[int, int, str] | None:
    """Extract (running, total, status) for `stack` from `stack-updates` TSV output."""
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("STACK\t"):
            continue
        cols = line.split("\t")
        if len(cols) >= 5 and cols[0] == stack:
            if "/" not in cols[1]:
                return None
            r_str, t_str = cols[1].split("/", 1)
            try:
                return int(r_str), int(t_str), cols[4]
            except ValueError:
                return None
    return None


async def _verify_stack_rollout(cfg: HostConfig, stack: str) -> tuple[bool, str]:
    """Run a scoped post-rollout smoke check using `stack-updates` and `stack-plan`."""
    try:
        updates_out = await _run_remote(cfg, f"stack-updates offline {stack}")
    except RuntimeError as exc:
        return False, f"stack-updates failed: {exc}"

    row = _parse_stack_updates_row(updates_out, stack)
    if row is None:
        return False, f"stack-updates did not return a valid status row for '{stack}'"

    running, total, status_col = row
    if total == 0 or running < total or status_col == "degraded":
        return False, f"{running}/{total} containers running (status={status_col})"

    try:
        plan_out = await _run_remote(cfg, f"stack-plan {stack}")
    except RuntimeError as exc:
        return False, f"stack-plan failed: {exc}"

    if "(unhealthy)" in plan_out.lower() or re.search(
        r"\brestarting\b", plan_out, re.IGNORECASE
    ):
        return False, "stack-plan reported unhealthy or restarting container(s)"

    return True, f"{running}/{total} containers running, status={status_col}"


async def _finalize_verified_rollout(cfg: HostConfig, stack: str, rollout_out: str) -> str:
    """Verify a rollout and automatically trigger `stack-rollback` if the smoke check fails."""
    ok, detail = await _verify_stack_rollout(cfg, stack)
    if ok:
        return f"{rollout_out}\n\n[verify] OK: {detail}"

    try:
        rollback_out = await _run_remote(
            cfg, f"stack-rollback {stack}", timeout_s=_SSH_BUILD_TIMEOUT_S
        )
    except RuntimeError as rb_exc:
        raise RuntimeError(
            f"Post-rollout smoke check failed for stack '{stack}' on '{cfg.name}': {detail}.\n"
            f"AUTO-ROLLBACK: FAILED ({rb_exc})"
        ) from rb_exc

    raise RuntimeError(
        f"Post-rollout smoke check failed for stack '{stack}' on '{cfg.name}': {detail}.\n"
        f"AUTO-ROLLBACK: SUCCEEDED\n{rollback_out}"
    )


@_audited_tool(annotations=_WRITE)
async def stack_apply(
    host: str,
    stack: str,
    action: Literal["pull", "up", "restart", "pull-up", "build", "up-build", "deploy", "down"],
    confirm: bool = False,
    verify: bool = False,
) -> str:
    """Apply a scoped Docker Compose action according to host tier policy.

    Actions:
    - pull / up / restart / pull-up: standard lifecycle (pull-up = config --quiet -> pull -> up -d).
    - build / up-build: build images locally (up-build = config --quiet -> up -d --build -> ps).
    - deploy: git pull --ff-only -> config --quiet -> up -d --build -> ps (180s timeout).
    - down: docker compose down without removing volumes; always requires confirm=True.
    When verify=True, runs a post-rollout smoke check (`stack-updates` + `stack-plan`) and
    automatically triggers `stack-rollback` on failure.
    """
    cfg = _get_host(host)
    check_stack_apply(cfg, stack, action, confirm)
    if verify and action not in _VERIFY_STACK_ACTIONS:
        allowed = ", ".join(_VERIFY_STACK_ACTIONS)
        raise PolicyError(
            f"verify=True is only supported for container-starting actions ({allowed}), "
            f"not '{action}'."
        )
    if action in _SNAPSHOT_STACK_ACTIONS and cfg.pve_host and cfg.pve_vmid is not None:
        pve_cfg = _get_host(cfg.pve_host)
        await _require_recent_agent_snapshot(
            pve_cfg,
            cfg.pve_vmid,
            cfg.snapshot_max_age_hours,
            f"stack_apply '{stack}' ({action})",
        )
    timeout_s = _SSH_BUILD_TIMEOUT_S if action in _BUILD_STACK_ACTIONS else None
    auth_payload = (
        await _resolve_workstation_registry_auth()
        if action in ("pull", "pull-up")
        else None
    )
    remote_cmd = (
        f"stack-apply {stack} {action} with-auth"
        if auth_payload is not None
        else f"stack-apply {stack} {action}"
    )
    try:
        out = await _run_remote(
            cfg, remote_cmd, stdin_data=auth_payload, timeout_s=timeout_s
        )
    except RuntimeError as exc:
        if action in ("pull", "pull-up") and _REGISTRY_AUTH_ERROR_RE.search(str(exc)):
            unchanged = " Running containers were left untouched." if action == "pull-up" else ""
            raise RuntimeError(
                f"{exc}\nHint: Registry authentication failed while pulling images for stack "
                f"'{stack}' on '{cfg.name}'.{unchanged} Make the package public or update "
                "registry credentials on the host (e.g. `docker login` with `read:packages` "
                "for GHCR), then retry."
            ) from exc
        raise
    if verify:
        return await _finalize_verified_rollout(cfg, stack, out)
    return out


@_audited_tool(annotations=_WRITE)
async def stack_bootstrap(
    host: str,
    root: str,
    stack: str,
    source: Literal["git", "bundle", "compose"],
    repo_url: str = "",
    compose_yaml: str = "",
    confirm: bool = False,
    branch: str = "main",
) -> str:
    """Bootstrap a new Docker Compose stack under an allowlisted stack root and register it.

    - source="bundle": packages repo_url locally (using workstation credentials) into a git bundle
      (max 50 MiB) and pipes it over SSH stdin (no Git keys needed on the VM).
    - source="git": clones repo_url directly on the VM (matching allowed_repo_prefixes).
    - source="compose": writes compose_yaml over SSH stdin to <root_dir>/<stack>/docker-compose.yml.
    Validates with `docker compose config --quiet` and rolls back on failure; critical needs confirm=True.
    """
    cfg = _get_host(host)
    check_stack_bootstrap(
        cfg,
        root,
        stack,
        source,
        repo_url=repo_url,
        compose_yaml=compose_yaml,
        confirm=confirm,
        branch=branch,
    )
    if source == "bundle":
        bundle_bytes = await _create_local_git_bundle(repo_url, branch=branch)
        out = await _run_remote(
            cfg,
            f"stack-bootstrap {root} {stack} bundle {repo_url}",
            stdin_data=bundle_bytes,
            timeout_s=_SSH_BUILD_TIMEOUT_S,
        )
    elif source == "git":
        out = await _run_remote(
            cfg,
            f"stack-bootstrap {root} {stack} git {repo_url}",
            timeout_s=_SSH_BUILD_TIMEOUT_S,
        )
    else:
        out = await _run_remote(
            cfg,
            f"stack-bootstrap {root} {stack} compose",
            stdin_data=compose_yaml,
            timeout_s=_SSH_BUILD_TIMEOUT_S,
        )
    register_bootstrapped_stack(
        _DEFAULT_CONFIG,
        host,
        stack,
        repo_url=repo_url if source in ("git", "bundle") else "",
    )
    return out


@_audited_tool(annotations=_WRITE)
async def stack_sync(
    host: str,
    stack: str,
    branch: str = "main",
    repo_url: str = "",
    build: bool = True,
    confirm: bool = False,
    verify: bool = False,
) -> str:
    """Sync an allowlisted git-backed stack via a zero-key local git bundle over SSH stdin.

    Resolves repo_url (or host.stack_repos[stack]), creates a single-branch bundle locally (max 50 MiB),
    verifies and fast-forwards on the VM, and runs `docker compose up -d --build` when build=True.
    When verify=True, runs a post-rollout smoke check (`stack-updates` + `stack-plan`) and
    automatically triggers `stack-rollback` on failure.
    """
    cfg = _get_host(host)
    effective_repo = check_stack_sync(
        cfg, stack, repo_url=repo_url, confirm=confirm, branch=branch
    )
    if cfg.pve_host and cfg.pve_vmid is not None:
        pve_cfg = _get_host(cfg.pve_host)
        await _require_recent_agent_snapshot(
            pve_cfg,
            cfg.pve_vmid,
            cfg.snapshot_max_age_hours,
            f"stack_sync '{stack}'",
        )
    bundle_bytes = await _create_local_git_bundle(effective_repo, branch=branch)
    mode = "build" if build else "pull-only"
    out = await _run_remote(
        cfg,
        f"stack-sync {stack} {branch} {mode}",
        stdin_data=bundle_bytes,
        timeout_s=_SSH_BUILD_TIMEOUT_S,
    )
    if verify:
        return await _finalize_verified_rollout(cfg, stack, out)
    return out


@_audited_tool(annotations=_WRITE)
async def stack_rollback(host: str, stack: str, confirm: bool = False) -> str:
    """Roll back a stack to its previously captured .infra-agent-prev state.

    Restores the recorded git HEAD (if in a clean git repo), re-tags previously
    running container images if still present locally, and runs `docker compose up -d`.
    Always requires confirm=True on non-sensitive hosts.
    """
    cfg = _get_host(host)
    check_stack_rollback(cfg, stack, confirm)
    return await _run_remote(cfg, f"stack-rollback {stack}", timeout_s=_SSH_BUILD_TIMEOUT_S)


def _read_env_file(env_file: str) -> str:
    """Read and validate a local .env file's size, NUL absence, and UTF-8 encoding."""
    path = Path(env_file)
    if not path.is_file():
        raise PolicyError(f"env_file not found or not a regular file: '{env_file}'.")
    raw_bytes = path.read_bytes()
    if b"\x00" in raw_bytes:
        raise PolicyError("env_file must not contain NUL bytes.")
    if len(raw_bytes) > _ENV_FILE_MAX_BYTES:
        raise PolicyError(
            f"env_file is {len(raw_bytes)} bytes, exceeding the {_ENV_FILE_MAX_BYTES}-byte limit."
        )
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyError("env_file must be valid UTF-8.") from exc


@_audited_tool(annotations=_WRITE)
async def stack_env_set(
    host: str,
    stack: str,
    env_file: str,
    confirm: bool = False,
) -> str:
    """Blind-pipe a local .env file over SSH stdin to <stack_dir>/.env (0600) without returning values.

    Designed for `request_secret(delivery="file")` or local `.env` paths; validates `KEY=VALUE`
    syntax, rejects NUL bytes, enforces the 64 KiB cap, and returns only key names (`KEY=[SET]`).
    """
    cfg = _get_host(host)
    content = await asyncio.to_thread(_read_env_file, env_file)
    keys = check_stack_env_set(cfg, stack, content, confirm=confirm)
    await _run_remote(cfg, f"stack-env-set {stack}", stdin_data=content)
    # INVARIANT: never echo secret values back to the caller; return only validated key names.
    return "\n".join(f"{k}=[SET]" for k in keys)


@_audited_tool(annotations=_WRITE)
async def docker_prune(host: str, confirm: bool = False) -> str:
    """Remove dangling images and build cache only (never volumes, networks or containers)."""
    cfg = _get_host(host)
    check_docker_prune(cfg, confirm)
    return await _run_remote(cfg, "docker-prune")


@_audited_tool(annotations=_WRITE)
async def journal_vacuum(
    host: str,
    vacuum_time: str = "",
    vacuum_size: str = "",
    confirm: bool = False,
) -> str:
    """Vacuum systemd journal logs with bounded retention (vacuum_time e.g. '7d', vacuum_size e.g. '500M')."""
    cfg = _get_host(host)
    v_time, v_size = check_journal_vacuum(cfg, vacuum_time, vacuum_size, confirm)
    args = ["journal-vacuum"]
    if v_time:
        args.append(f"time={v_time}")
    if v_size:
        args.append(f"size={v_size}")
    return await _run_remote(cfg, " ".join(args))


@_audited_tool(annotations=_WRITE)
async def os_security_upgrade(host: str, confirm: bool = False) -> str:
    """Apply security-only OS upgrades via unattended-upgrade.

    Requires a recent agent-* snapshot when pve_host and pve_vmid are configured.
    """
    cfg = _get_host(host)
    check_os_security_upgrade(cfg, confirm)
    if cfg.pve_host and cfg.pve_vmid is not None:
        pve_cfg = _get_host(cfg.pve_host)
        await _require_recent_agent_snapshot(
            pve_cfg,
            cfg.pve_vmid,
            cfg.snapshot_max_age_hours,
            f"os_security_upgrade on '{cfg.name}'",
        )
    return await _run_remote(cfg, "os-security-upgrade", timeout_s=_SSH_BUILD_TIMEOUT_S)


@_audited_tool(annotations=_WRITE)
async def unit_restart(host: str, unit: str, confirm: bool = False) -> str:
    """Restart an allowlisted systemd unit (restart_units); critical hosts require confirm=True."""
    cfg = _get_host(host)
    check_unit_restart(cfg, unit, confirm)
    return await _run_remote(cfg, f"unit-restart {unit}")


@_audited_tool(annotations=_WRITE)
async def pve_guest_action(
    host: str,
    vmid: int,
    action: Literal["start", "stop", "reboot"],
    confirm: bool = False,
) -> str:
    """Start, stop or reboot an allowlisted Proxmox guest (allowed_vmids); stop/reboot need confirm=True."""
    cfg = _get_host(host)
    check_pve_guest_action(cfg, vmid, action, confirm)
    if action in _SNAPSHOT_PVE_GUEST_ACTIONS:
        max_age_hours = _resolve_guest_snapshot_max_age(
            cfg.name, vmid, cfg.snapshot_max_age_hours
        )
        await _require_recent_agent_snapshot(
            cfg,
            vmid,
            max_age_hours,
            f"pve_guest_action '{action}' on VMID {vmid}",
        )
    return await _run_remote(cfg, f"pve-guest {vmid} {action}")


@_audited_tool(annotations=_WRITE)
async def pve_snapshot_action(
    host: str,
    vmid: int,
    action: Literal["create", "rollback", "delete"],
    name: str,
    confirm: bool = False,
) -> str:
    """Create, rollback or delete a snapshot on an allowlisted Proxmox guest (allowed_vmids).

    create and delete require an 'agent-' prefix; rollback and delete always require confirm=True.
    """
    cfg = _get_host(host)
    check_pve_snapshot_action(cfg, vmid, action, name, confirm)
    return await _run_remote(cfg, f"pve-snapshot {vmid} {action} {name}")


@_audited_tool(annotations=_WRITE)
async def pve_snapshot_gc(
    host: str,
    vmid: int,
    keep: int = 3,
    confirm: bool = False,
) -> str:
    """Prune older 'agent-*' snapshots on an allowlisted Proxmox guest, keeping the newest N.

    Human/manual snapshots are never touched; always requires confirm=True after pve_snapshot_list.
    """
    cfg = _get_host(host)
    check_pve_snapshot_gc(cfg, vmid, keep, confirm)
    return await _run_remote(cfg, f"pve-snapshot-gc {vmid} {keep}")


@_audited_tool(annotations=_WRITE)
async def pve_notes_set(
    host: str,
    vmid: int,
    notes: str,
    confirm: bool = False,
) -> str:
    """Write Markdown notes to an allowlisted Proxmox guest (allowed_vmids) over SSH stdin.

    Capped at 16384 UTF-8 bytes; fails closed on detected secrets; critical hosts need confirm=True.
    """
    cfg = _get_host(host)
    check_pve_notes_set(cfg, vmid, notes, confirm)
    return await _run_remote(cfg, f"pve-notes-set {vmid}", stdin_data=notes)


@_audited_tool(annotations=_WRITE)
async def self_update(host: str, confirm: bool = False) -> str:
    """Update remote infra-agent-ctl from the pinned GitHub raw URL (requires confirm=True)."""
    cfg = _get_host(host)
    check_self_update(cfg, confirm)
    return await _run_remote(cfg, "self-update")


@mcp.tool(annotations=_READ)
async def audit_summary(since_hours: int = 168, host: str = "") -> str:
    """Summarize local MCP tool invocations (counts, denials, errors, duration, output chars)."""
    return summarize_audit(
        resolve_audit_log_path(_DEFAULT_CONFIG),
        since_hours=since_hours,
        host=host,
    )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
