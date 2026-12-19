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
_GITHUB_TOKEN_KEYS = ("token", "pat", "github_token", "password")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BAO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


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

    def read_kv_v2_sync(self, logical_path: str) -> dict[str, object]:
        """Read a KV v2 secret into memory, retrying once on HTTP 403 (token expiry/revocation)."""
        try:
            api_path = to_kv_v2_data_path(logical_path)
        except ValueError as exc:
            raise OpenBaoError(str(exc)) from exc
        token = self._get_token()
        try:
            _, body = self._http_json("GET", api_path, token=token)
        except OpenBaoError as exc:
            if "HTTP 403" not in str(exc):
                raise
            token = self._get_token(force_relogin=True)
            _, body = self._http_json("GET", api_path, token=token)
        outer = body.get("data")
        inner = outer.get("data") if isinstance(outer, dict) else None
        if not isinstance(inner, dict):
            raise OpenBaoError(f"OpenBao KV v2 secret '{logical_path}' has no data object.")
        return inner

    async def read_kv_v2(self, logical_path: str) -> dict[str, object]:
        """Async wrapper around ``read_kv_v2_sync``."""
        return await asyncio.to_thread(self.read_kv_v2_sync, logical_path)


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
