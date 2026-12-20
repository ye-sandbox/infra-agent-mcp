"""In-memory OpenBao AppRole client for server-side secret injection (never exposed to LLMs)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from infra_agent_mcp.redaction import redact_secrets

_DEFAULT_TIMEOUT_S = 10.0
_DEFAULT_GITHUB_RO_PATH = "secret/infra/github/ro"
_DEFAULT_SSH_CA_MOUNT = "ssh-client-signer"
_DEFAULT_SSH_CA_ROLE = "infra-agent-mcp"
_DEFAULT_SSH_CA_PRINCIPAL = "ai-agent"
_GITHUB_TOKEN_KEYS = ("token", "pat", "github_token", "password")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BAO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SSH_TTL_RE = re.compile(r"^[1-9][0-9]{0,3}([smh])$")
_SSH_PUBKEY_RE = re.compile(
    r"^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|"
    r"sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) "
    r"[A-Za-z0-9+/=]+( [A-Za-z0-9@._:+-]+)*$"
)


class OpenBaoError(RuntimeError):
    """Raised when OpenBao authentication, validation, or secret lookup fails."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject HTTP redirects so X-Vault-Token cannot be forwarded to another host."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise OpenBaoError(f"OpenBao returned unexpected redirect (HTTP {code}); refusing to follow.")


def validate_bao_path(raw_path: str) -> str:
    """Validate and normalize a KV v2 path under ``secret/`` (returns ``<mount>/<subpath>``)."""
    if not isinstance(raw_path, str):
        raise ValueError("Invalid OpenBao path: must be a string.")
    path = raw_path.strip()
    if not path or path.startswith("-") or "\x00" in path or "?" in path or "#" in path:
        raise ValueError(
            "Invalid OpenBao path: must be non-empty without query/fragment, NUL, or leading '-'."
        )
    if any(ch.isspace() for ch in path) or "\\" in path or ".." in path:
        raise ValueError("Invalid OpenBao path: whitespace, backslashes, and '..' are forbidden.")
    normalized = path.strip("/")
    parts = normalized.split("/")
    if len(parts) < 2 or parts[0] != "secret":
        raise ValueError("Invalid OpenBao path: must start with 'secret/' (e.g. 'secret/apps/prod/app').")
    if parts[1] == "data":
        if len(parts) < 3:
            raise ValueError("Invalid OpenBao path: missing subpath after 'secret/data/'.")
        subparts = parts[2:]
    else:
        subparts = parts[1:]
    for seg in subparts:
        if not _BAO_SEGMENT_RE.match(seg):
            raise ValueError(f"Invalid OpenBao path segment '{seg}'.")
    return "secret/" + "/".join(subparts)


def to_kv_v2_data_path(logical_path: str) -> str:
    """Convert validated ``secret/<subpath>`` into KV v2 API path ``secret/data/<subpath>``."""
    clean = validate_bao_path(logical_path)
    _, subpath = clean.split("/", 1)
    return f"secret/data/{subpath}"


def validate_ssh_ca_mount(raw_mount: str) -> str:
    """Validate an OpenBao SSH secrets engine mount path (e.g. ``ssh-client-signer``)."""
    if not isinstance(raw_mount, str):
        raise ValueError("Invalid SSH CA mount: must be a string.")
    mount = raw_mount.strip().strip("/")
    if not mount or mount.startswith("-") or "\x00" in mount or "?" in mount or "#" in mount:
        raise ValueError(
            "Invalid SSH CA mount: must be non-empty without query/fragment, NUL, or leading '-'."
        )
    if any(ch.isspace() for ch in mount) or "\\" in mount or ".." in mount:
        raise ValueError("Invalid SSH CA mount: whitespace, backslashes, and '..' are forbidden.")
    for seg in mount.split("/"):
        if not _BAO_SEGMENT_RE.match(seg):
            raise ValueError(f"Invalid SSH CA mount segment '{seg}'.")
    return mount


def validate_ssh_ca_role(raw_role: str) -> str:
    """Validate a single-segment OpenBao SSH signing role name."""
    if not isinstance(raw_role, str):
        raise ValueError("Invalid SSH CA role: must be a string.")
    role = raw_role.strip()
    if not role or ".." in role or not _BAO_SEGMENT_RE.match(role):
        raise ValueError(f"Invalid SSH CA role '{role}'.")
    return role


def parse_ssh_ttl_seconds(raw_ttl: str) -> float:
    """Validate and convert an SSH certificate TTL string (e.g. ``5m``, ``300s``, ``1h``) to seconds."""
    if not isinstance(raw_ttl, str):
        raise ValueError("Invalid SSH CA TTL: must be a string.")
    ttl = raw_ttl.strip()
    match = _SSH_TTL_RE.match(ttl)
    if not match:
        raise ValueError(f"Invalid SSH CA TTL '{ttl}': expected '<N><s|m|h>' (e.g. '5m').")
    amount = int(ttl[:-1])
    unit = match.group(1)
    multiplier = {"s": 1, "m": 60, "h": 3600}[unit]
    return float(amount * multiplier)


def validate_ssh_public_key(raw_key: str) -> str:
    """Validate a single-line OpenSSH public key before sending it to OpenBao to sign."""
    if not isinstance(raw_key, str):
        raise ValueError("Invalid SSH public key: must be a string.")
    key = raw_key.rstrip("\r\n")
    if not key or "\n" in key or "\r" in key or "\x00" in key or not _SSH_PUBKEY_RE.match(key):
        raise ValueError("Invalid SSH public key: must be a single-line OpenSSH public key.")
    return key


def render_env_content(data: dict[str, object]) -> str:
    """Serialize a KV v2 mapping into .env ``KEY=VALUE`` lines without allowing line injection."""
    if not data:
        raise OpenBaoError("OpenBao secret contains no keys.")
    lines: list[str] = []
    for key, value in data.items():
        if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
            raise OpenBaoError(
                f"OpenBao secret contains invalid .env key '{redact_secrets(str(key))}'."
            )
        if isinstance(value, bool):
            rendered = "true" if value else "false"
        elif isinstance(value, (str, int, float)):
            rendered = str(value)
        elif value is None:
            rendered = ""
        else:
            raise OpenBaoError(f"OpenBao key '{key}' has unsupported non-scalar value type.")
        if "\x00" in rendered or "\n" in rendered or "\r" in rendered:
            raise OpenBaoError(
                f"OpenBao key '{key}' contains NUL or newline characters unsupported in line-based .env."
            )
        lines.append(f"{key}={rendered}")
    return "\n".join(lines) + "\n"


def _validate_addr(addr: str) -> str:
    clean = addr.strip().rstrip("/")
    parsed = urlparse(clean)
    # INVARIANT: Require HTTPS so AppRole credentials and X-Vault-Token never cross plaintext HTTP.
    if parsed.scheme != "https" or not parsed.netloc:
        raise OpenBaoError("Invalid BAO_ADDR: must be an https:// URL.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise OpenBaoError("Invalid BAO_ADDR: must not include credentials, query, or fragment.")
    return clean


def _build_ssl_context(cacert: str) -> ssl.SSLContext:
    if cacert:
        if not os.path.isfile(cacert):
            raise OpenBaoError(f"BAO_CACERT file not found: '{cacert}'.")
        return ssl.create_default_context(cafile=cacert)
    return ssl.create_default_context()


@dataclass(frozen=True)
class OpenBaoConfig:
    addr: str
    role_id: str
    secret_id: str
    cacert: str = ""
    namespace: str = ""
    timeout_s: float = _DEFAULT_TIMEOUT_S

    def cache_key(self) -> tuple[str, str, str, str, str]:
        return (self.addr, self.role_id, self.secret_id, self.cacert, self.namespace)

    @classmethod
    def from_env(cls) -> OpenBaoConfig | None:
        addr = os.environ.get("BAO_ADDR", "").strip()
        role_id = os.environ.get("BAO_ROLE_ID", "").strip()
        secret_id = os.environ.get("BAO_SECRET_ID", "").strip()
        if not (addr and role_id and secret_id):
            return None
        return cls(
            addr=_validate_addr(addr),
            role_id=role_id,
            secret_id=secret_id,
            cacert=os.environ.get("BAO_CACERT", "").strip(),
            namespace=os.environ.get("BAO_NAMESPACE", "").strip(),
        )


@dataclass(frozen=True)
class SignedSSHCert:
    """Signed SSH user certificate returned by OpenBao's ssh-client-signer engine."""

    signed_key: str
    serial_number: str
    ttl_s: float


@dataclass
class _CachedToken:
    token: str
    expires_at: float
    lease_duration: float
    renewable: bool


class OpenBaoClient:
    """Thread-safe OpenBao client holding an AppRole client token purely in memory."""

    def __init__(self, config: OpenBaoConfig) -> None:
        self._config = config
        self._ssl_context = _build_ssl_context(config.cacert)
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self._ssl_context),
            _NoRedirectHandler(),
        )
        self._lock = threading.Lock()
        self._token: _CachedToken | None = None

    @property
    def config(self) -> OpenBaoConfig:
        return self._config

    def clear_cache(self) -> None:
        """Drop any cached in-memory client token."""
        with self._lock:
            self._token = None

    def _scrub(self, text: str) -> str:
        scrubbed = redact_secrets(text)
        for secret in (self._config.secret_id, self._token.token if self._token else ""):
            if secret:
                scrubbed = scrubbed.replace(secret, "[REDACTED]")
        return scrubbed

    def _http_json(
        self,
        method: str,
        api_path: str,
        *,
        token: str | None = None,
        payload: dict[str, object] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        url = f"{self._config.addr}/v1/{api_path.lstrip('/')}"
        headers = {"Accept": "application/json"}
        if token:
            headers["X-Vault-Token"] = token
        if self._config.namespace:
            headers["X-Vault-Namespace"] = self._config.namespace
        body_bytes: bytes | None = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body_bytes = json.dumps(payload).encode("utf-8")
        if not url.startswith("https://"):
            raise OpenBaoError("Refusing non-HTTPS OpenBao URL.")
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)  # noqa: S310
        try:
            with self._opener.open(req, timeout=self._config.timeout_s) as resp:
                status = int(resp.status)
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            # INVARIANT: Do not embed raw OpenBao error bodies; surface only status code.
            raise OpenBaoError(f"OpenBao HTTP {exc.code} for '{api_path}'.") from None
        except OpenBaoError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise OpenBaoError(
                f"OpenBao request failed for '{api_path}': {self._scrub(str(exc))}"
            ) from None
        if not raw:
            return status, {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except ValueError as exc:
            raise OpenBaoError(f"OpenBao returned invalid JSON for '{api_path}'.") from exc
        if not isinstance(parsed, dict):
            raise OpenBaoError(f"OpenBao returned unexpected JSON payload for '{api_path}'.")
        return status, parsed

    def _store_auth_token(self, auth: dict[str, Any]) -> _CachedToken:
        client_token = auth.get("client_token")
        if not isinstance(client_token, str) or not client_token:
            raise OpenBaoError("OpenBao auth response missing client_token.")
        lease_raw = auth.get("lease_duration", 0)
        lease = float(lease_raw) if isinstance(lease_raw, (int, float)) and lease_raw > 0 else 60.0
        renewable = bool(auth.get("renewable", False))
        cached = _CachedToken(
            token=client_token,
            expires_at=time.monotonic() + lease,
            lease_duration=lease,
            renewable=renewable,
        )
        self._token = cached
        return cached

    def _login_locked(self) -> _CachedToken:
        _, body = self._http_json(
            "POST",
            "auth/approle/login",
            payload={
                "role_id": self._config.role_id,
                "secret_id": self._config.secret_id,
            },
        )
        auth = body.get("auth")
        if not isinstance(auth, dict):
            raise OpenBaoError("OpenBao AppRole login response missing 'auth' object.")
        return self._store_auth_token(auth)

    def _needs_refresh(self, cached: _CachedToken) -> bool:
        skew = min(60.0, max(5.0, cached.lease_duration * 0.2))
        return time.monotonic() >= (cached.expires_at - skew)

    def _get_token(self, *, force_relogin: bool = False) -> str:
        with self._lock:
            cached = self._token
            if not force_relogin and cached is not None:
                if not self._needs_refresh(cached):
                    return cached.token
                if cached.renewable and time.monotonic() < cached.expires_at:
                    try:
                        _, body = self._http_json("POST", "auth/token/renew-self", token=cached.token)
                        auth = body.get("auth")
                        if isinstance(auth, dict):
                            return self._store_auth_token(auth).token
                    except OpenBaoError:
                        pass
            return self._login_locked().token

    def _authed_http_json(
        self,
        method: str,
        api_path: str,
        *,
        payload: dict[str, object] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Execute an authenticated request, retrying once on HTTP 403 (token expiry/revocation)."""
        token = self._get_token()
        try:
            return self._http_json(method, api_path, token=token, payload=payload)
        except OpenBaoError as exc:
            if "HTTP 403" not in str(exc):
                raise
            token = self._get_token(force_relogin=True)
            return self._http_json(method, api_path, token=token, payload=payload)

    def read_kv_v2_sync(self, logical_path: str) -> dict[str, object]:
        """Read a KV v2 secret into memory, retrying once on HTTP 403 (token expiry/revocation)."""
        try:
            api_path = to_kv_v2_data_path(logical_path)
        except ValueError as exc:
            raise OpenBaoError(str(exc)) from exc
        _, body = self._authed_http_json("GET", api_path)
        outer = body.get("data")
        inner = outer.get("data") if isinstance(outer, dict) else None
        if not isinstance(inner, dict):
            raise OpenBaoError(f"OpenBao KV v2 secret '{logical_path}' has no data object.")
        return inner

    async def read_kv_v2(self, logical_path: str) -> dict[str, object]:
        """Async wrapper around ``read_kv_v2_sync``."""
        return await asyncio.to_thread(self.read_kv_v2_sync, logical_path)

    def sign_ssh_public_key_sync(
        self,
        public_key: str,
        *,
        mount: str = _DEFAULT_SSH_CA_MOUNT,
        role: str = _DEFAULT_SSH_CA_ROLE,
        valid_principals: str = _DEFAULT_SSH_CA_PRINCIPAL,
        ttl: str = "5m",
    ) -> SignedSSHCert:
        """Sign an ephemeral SSH public key via OpenBao's SSH client-signer secrets engine."""
        try:
            clean_mount = validate_ssh_ca_mount(mount)
            clean_role = validate_ssh_ca_role(role)
            clean_key = validate_ssh_public_key(public_key)
            clean_principal = validate_ssh_ca_role(valid_principals)
            ttl_s = parse_ssh_ttl_seconds(ttl)
        except ValueError as exc:
            raise OpenBaoError(str(exc)) from exc
        api_path = f"{clean_mount}/sign/{clean_role}"
        payload: dict[str, object] = {
            "public_key": clean_key,
            "valid_principals": clean_principal,
            "ttl": ttl.strip(),
        }
        _, body = self._authed_http_json("POST", api_path, payload=payload)
        data = body.get("data")
        signed_key = data.get("signed_key") if isinstance(data, dict) else None
        if (
            not isinstance(signed_key, str)
            or "\n" in signed_key.rstrip("\r\n")
            or "-cert-v01@openssh.com " not in signed_key
        ):
            raise OpenBaoError(f"OpenBao SSH sign response at '{api_path}' missing valid signed_key.")
        serial_raw = data.get("serial_number", "") if isinstance(data, dict) else ""
        lease_raw = body.get("lease_duration", 0)
        if isinstance(lease_raw, (int, float)) and lease_raw > 0:
            effective_ttl = min(ttl_s, float(lease_raw))
        else:
            effective_ttl = ttl_s
        return SignedSSHCert(
            signed_key=signed_key.rstrip("\r\n") + "\n",
            serial_number=str(serial_raw),
            ttl_s=effective_ttl,
        )

    async def sign_ssh_public_key(
        self,
        public_key: str,
        *,
        mount: str = _DEFAULT_SSH_CA_MOUNT,
        role: str = _DEFAULT_SSH_CA_ROLE,
        valid_principals: str = _DEFAULT_SSH_CA_PRINCIPAL,
        ttl: str = "5m",
    ) -> SignedSSHCert:
        """Async wrapper around ``sign_ssh_public_key_sync``."""
        return await asyncio.to_thread(
            self.sign_ssh_public_key_sync,
            public_key,
            mount=mount,
            role=role,
            valid_principals=valid_principals,
            ttl=ttl,
        )


_CLIENT_LOCK = threading.Lock()
_CACHED_CLIENT: OpenBaoClient | None = None


def reset_default_client() -> None:
    """Clear the cached process-wide OpenBao client (intended for tests)."""
    global _CACHED_CLIENT
    with _CLIENT_LOCK:
        _CACHED_CLIENT = None


def get_default_client(*, required: bool = False) -> OpenBaoClient | None:
    """Return a cached OpenBaoClient from env, or None when unconfigured (unless required=True)."""
    global _CACHED_CLIENT
    config = OpenBaoConfig.from_env()
    if config is None:
        if required:
            raise OpenBaoError(
                "OpenBao is not configured (set BAO_ADDR, BAO_ROLE_ID, and BAO_SECRET_ID)."
            )
        return None
    with _CLIENT_LOCK:
        if _CACHED_CLIENT is None or _CACHED_CLIENT.config.cache_key() != config.cache_key():
            _CACHED_CLIENT = OpenBaoClient(config)
        return _CACHED_CLIENT


async def read_github_ro_credentials(
    *,
    path: str = _DEFAULT_GITHUB_RO_PATH,
    client: OpenBaoClient | None = None,
) -> tuple[str, str] | None:
    """Read (username, token) from OpenBao GitHub RO secret; returns None if unavailable."""
    active = client if client is not None else _safe_get_client()
    if active is None:
        return None
    try:
        data = await active.read_kv_v2(path)
    except OpenBaoError:
        return None
    token = ""
    for key in _GITHUB_TOKEN_KEYS:
        raw = data.get(key)
        if isinstance(raw, str) and raw.strip():
            token = raw.strip()
            break
    if not token:
        return None
    raw_user = data.get("username")
    username = raw_user.strip() if isinstance(raw_user, str) and raw_user.strip() else "x-access-token"
    return username, token


def _safe_get_client() -> OpenBaoClient | None:
    try:
        return get_default_client(required=False)
    except OpenBaoError:
        return None
