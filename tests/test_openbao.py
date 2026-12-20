"""Hermetic unit tests for the in-memory OpenBao client and OpenTofu wrapper."""

from __future__ import annotations

import asyncio
import io
import json
import os
import shutil
import subprocess
import urllib.error
from pathlib import Path

import pytest

from infra_agent_mcp import openbao

BASH = shutil.which("bash") or "/bin/bash"
TOFU_WRAPPER = Path(__file__).parent.parent / "iac" / "proxmox" / "scripts" / "tofu-with-bao.sh"


class _FakeResponse:
    def __init__(self, payload: dict[str, object], status: int = 200) -> None:
        self.status = status
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _make_config(**overrides: object) -> openbao.OpenBaoConfig:
    defaults: dict[str, object] = {
        "addr": "https://bao.example.internal",
        "role_id": "role-id-test",
        "secret_id": "secret-id-super-secret",
    }
    defaults.update(overrides)
    return openbao.OpenBaoConfig(**defaults)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("raw", "expected_logical", "expected_api"),
    [
        (
            "secret/apps/prod/whatsapp-api",
            "secret/apps/prod/whatsapp-api",
            "secret/data/apps/prod/whatsapp-api",
        ),
        (
            "/secret/data/infra/github/ro/",
            "secret/infra/github/ro",
            "secret/data/infra/github/ro",
        ),
        (
            "secret/infra/proxmox/opentofu",
            "secret/infra/proxmox/opentofu",
            "secret/data/infra/proxmox/opentofu",
        ),
    ],
)
def test_validate_and_normalize_bao_path(raw: str, expected_logical: str, expected_api: str) -> None:
    assert openbao.validate_bao_path(raw) == expected_logical
    assert openbao.to_kv_v2_data_path(raw) == expected_api


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "other/apps/prod/x",
        "secret",
        "secret/",
        "secret/data",
        "secret/data/",
        "secret/../sys/health",
        "secret/apps/prod/app?version=1",
        "secret/apps/prod/app#frag",
        "secret/apps/prod/bad space",
        "secret/apps\\prod",
        "-secret/apps/prod",
        "secret/apps/-flag",
        "secret/apps/bad\x00name",
    ],
)
def test_validate_bao_path_rejects_invalid(bad_path: str) -> None:
    with pytest.raises(ValueError):
        openbao.validate_bao_path(bad_path)


def test_render_env_content_valid_and_guards() -> None:
    rendered = openbao.render_env_content(
        {"API_KEY": "abc=123", "PORT": 8080, "DEBUG": False, "EMPTY": None}
    )
    assert rendered == "API_KEY=abc=123\nPORT=8080\nDEBUG=false\nEMPTY=\n"

    with pytest.raises(openbao.OpenBaoError, match="no keys"):
        openbao.render_env_content({})
    with pytest.raises(openbao.OpenBaoError, match="invalid .env key"):
        openbao.render_env_content({"BAD-KEY": "1"})
    with pytest.raises(openbao.OpenBaoError, match="non-scalar"):
        openbao.render_env_content({"NESTED": {"a": 1}})
    with pytest.raises(openbao.OpenBaoError, match="newline"):
        openbao.render_env_content({"MULTI": "line1\nline2"})
    with pytest.raises(openbao.OpenBaoError, match="newline"):
        openbao.render_env_content({"CR": "line1\rINJECT=1"})
    with pytest.raises(openbao.OpenBaoError, match="NUL"):
        openbao.render_env_content({"NUL": "a\x00b"})


def test_config_from_env_and_https_enforcement(monkeypatch) -> None:
    for var in ("BAO_ADDR", "BAO_ROLE_ID", "BAO_SECRET_ID", "BAO_CACERT", "BAO_NAMESPACE"):
        monkeypatch.delenv(var, raising=False)
    assert openbao.OpenBaoConfig.from_env() is None

    monkeypatch.setenv("BAO_ADDR", "https://bao.example.internal")
    monkeypatch.setenv("BAO_ROLE_ID", "rid")
    assert openbao.OpenBaoConfig.from_env() is None

    monkeypatch.setenv("BAO_SECRET_ID", "sid")
    monkeypatch.setenv("BAO_NAMESPACE", "homelab")
    cfg = openbao.OpenBaoConfig.from_env()
    assert cfg is not None
    assert cfg.addr == "https://bao.example.internal"
    assert cfg.namespace == "homelab"

    monkeypatch.setenv("BAO_ADDR", "http://bao.example.internal")
    with pytest.raises(openbao.OpenBaoError, match="https://"):
        openbao.OpenBaoConfig.from_env()

    monkeypatch.setenv("BAO_ADDR", "https://user:pass@bao.example.internal")
    with pytest.raises(openbao.OpenBaoError, match="credentials"):
        openbao.OpenBaoConfig.from_env()

    monkeypatch.setenv("BAO_ADDR", "https://bao.example.internal")
    with pytest.raises(openbao.OpenBaoError, match="BAO_CACERT"):
        openbao.OpenBaoClient(_make_config(cacert="/nonexistent/ca.pem"))


def test_client_approle_cache_renew_and_403_retry(monkeypatch) -> None:
    clock = {"now": 100.0}
    monkeypatch.setattr(openbao.time, "monotonic", lambda: clock["now"])

    calls: list[tuple[str, str, str | None, dict[str, object] | None]] = []
    client = openbao.OpenBaoClient(_make_config(namespace="ns1"))

    responses: list[object] = [
        _FakeResponse({"auth": {"client_token": "tok-1", "lease_duration": 100, "renewable": True}}),
        _FakeResponse({"data": {"data": {"API_KEY": "v1"}}}),
        _FakeResponse({"data": {"data": {"API_KEY": "v2"}}}),
        _FakeResponse({"auth": {"client_token": "tok-2", "lease_duration": 100, "renewable": True}}),
        _FakeResponse({"data": {"data": {"API_KEY": "v3"}}}),
        urllib.error.HTTPError(
            "https://bao.example.internal/v1/secret/data/apps/a",
            403,
            "Forbidden",
            {},  # type: ignore[arg-type]
            io.BytesIO(b'{"errors":["permission denied secret-body-should-not-leak"]}'),
        ),
        _FakeResponse({"auth": {"client_token": "tok-3", "lease_duration": 100, "renewable": False}}),
        _FakeResponse({"data": {"data": {"API_KEY": "v4"}}}),
    ]

    def fake_open(req, timeout=10.0):
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        calls.append((req.get_method(), req.full_url, req.get_header("X-vault-token"), body))
        assert req.get_header("X-vault-namespace") == "ns1"
        nxt = responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    monkeypatch.setattr(client._opener, "open", fake_open)

    # First read logs in and caches token.
    assert client.read_kv_v2_sync("secret/apps/a") == {"API_KEY": "v1"}
    # Second read within TTL reuses tok-1 without login.
    clock["now"] = 120.0
    assert client.read_kv_v2_sync("secret/apps/a") == {"API_KEY": "v2"}
    # Near expiry (skew = 20s -> >= 180s), client renews via renew-self.
    clock["now"] = 185.0
    assert client.read_kv_v2_sync("secret/apps/a") == {"API_KEY": "v3"}
    # Server returns 403 -> client clears cache, re-logs in via AppRole, and retries once.
    assert client.read_kv_v2_sync("secret/apps/a") == {"API_KEY": "v4"}

    assert [c[0] for c in calls] == ["POST", "GET", "GET", "POST", "GET", "GET", "POST", "GET"]
    assert calls[0][1].endswith("/v1/auth/approle/login")
    assert calls[3][1].endswith("/v1/auth/token/renew-self")
    assert calls[3][2] == "tok-1"
    assert calls[6][1].endswith("/v1/auth/approle/login")
    assert calls[7][2] == "tok-3"


def test_client_errors_do_not_leak_body_or_secret_id(monkeypatch) -> None:
    client = openbao.OpenBaoClient(_make_config())

    def fake_http_err(req, timeout=10.0):
        raise urllib.error.HTTPError(
            req.full_url,
            500,
            "Internal Server Error",
            {},  # type: ignore[arg-type]
            io.BytesIO(b"secret-id-super-secret raw-body-leak"),
        )

    monkeypatch.setattr(client._opener, "open", fake_http_err)
    with pytest.raises(openbao.OpenBaoError, match="HTTP 500") as ei:
        client.read_kv_v2_sync("secret/apps/a")
    assert "secret-id-super-secret" not in str(ei.value)
    assert "raw-body-leak" not in str(ei.value)


def test_client_rejects_redirect() -> None:
    handler = openbao._NoRedirectHandler()
    with pytest.raises(openbao.OpenBaoError, match="redirect"):
        handler.redirect_request(None, None, 302, "Found", {}, "https://evil.example/")  # type: ignore[arg-type]


def test_read_github_ro_credentials(monkeypatch) -> None:
    openbao.reset_default_client()
    for var in ("BAO_ADDR", "BAO_ROLE_ID", "BAO_SECRET_ID"):
        monkeypatch.delenv(var, raising=False)
    assert asyncio.run(openbao.read_github_ro_credentials()) is None

    class FakeClient:
        def __init__(self, result: object) -> None:
            self._result = result

        async def read_kv_v2(self, path: str) -> dict[str, object]:
            assert path == "secret/infra/github/ro"
            if isinstance(self._result, Exception):
                raise self._result
            return self._result  # type: ignore[return-value]

    assert asyncio.run(
        openbao.read_github_ro_credentials(client=FakeClient({"token": "ghp_ro_123"}))  # type: ignore[arg-type]
    ) == ("x-access-token", "ghp_ro_123")
    assert asyncio.run(
        openbao.read_github_ro_credentials(
            client=FakeClient({"username": "yegear-ro", "pat": "github_pat_abc"})  # type: ignore[arg-type]
        )
    ) == ("yegear-ro", "github_pat_abc")
    assert (
        asyncio.run(
            openbao.read_github_ro_credentials(client=FakeClient(openbao.OpenBaoError("down")))  # type: ignore[arg-type]
        )
        is None
    )
    assert asyncio.run(openbao.read_github_ro_credentials(client=FakeClient({}))) is None  # type: ignore[arg-type]


def test_tofu_with_bao_wrapper(tmp_path: Path) -> None:
    if shutil.which("jq") is None:
        pytest.skip("jq not installed in test environment")

    bindir = tmp_path / "bin"
    bindir.mkdir()
    log_file = tmp_path / "calls.log"
    tofu_env_file = tmp_path / "tofu_env.txt"

    mock_curl = bindir / "curl"
    mock_curl.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
stdin_data=$(cat || true)
printf 'CURL %s | STDIN=%s\\n' "$*" "$stdin_data" >> "$TEST_LOG"
case "$*" in
  *"/v1/auth/approle/login"*)
    printf '{"auth":{"client_token":"hvs.ephemeral_token_test"}}'
    ;;
  *"/v1/secret/data/infra/proxmox/opentofu"*)
    printf '{"data":{"data":{"endpoint":"https://pve.internal:8006/","api_token":"tofu@pam!iac=fake-token"}}}'
    ;;
  *"/v1/auth/token/revoke-self"*)
    printf '{}'
    ;;
  *)
    exit 1
    ;;
esac
""",
        encoding="utf-8",
    )
    mock_curl.chmod(0o755)

    mock_tofu = bindir / "tofu"
    mock_tofu.write_text(
        """#!/usr/bin/env bash
set -euo pipefail
{
  printf 'ARGS=%s\\n' "$*"
  printf 'ENDPOINT=%s\\n' "${PROXMOX_VE_ENDPOINT:-}"
  printf 'TOKEN=%s\\n' "${PROXMOX_VE_API_TOKEN:-}"
  printf 'ROLE_LEAK=%s\\n' "${BAO_ROLE_ID:-UNSET}"
  printf 'SECRET_LEAK=%s\\n' "${BAO_SECRET_ID:-UNSET}"
} > "$TEST_TOFU_ENV"
exit "${TEST_TOFU_RC:-0}"
""",
        encoding="utf-8",
    )
    mock_tofu.chmod(0o755)

    base_env = {
        "PATH": f"{bindir}:/usr/bin:/bin",
        "BAO_ADDR": "https://bao.homelab.yegear.dev",
        "BAO_ROLE_ID": "test-role-id",
        "BAO_SECRET_ID": "test-secret-id",
        "TEST_LOG": str(log_file),
        "TEST_TOFU_ENV": str(tofu_env_file),
    }

    proc = subprocess.run(
        [BASH, str(TOFU_WRAPPER), "plan", "-out=main.tfplan"],
        env=base_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "test-secret-id" not in proc.stdout + proc.stderr
    assert "fake-token" not in proc.stdout + proc.stderr

    tofu_env = tofu_env_file.read_text(encoding="utf-8")
    assert "ARGS=plan -out=main.tfplan" in tofu_env
    assert "ENDPOINT=https://pve.internal:8006/" in tofu_env
    assert "TOKEN=tofu@pam!iac=fake-token" in tofu_env
    assert "ROLE_LEAK=UNSET" in tofu_env
    assert "SECRET_LEAK=UNSET" in tofu_env

    calls_log = log_file.read_text(encoding="utf-8")
    assert "/v1/auth/approle/login" in calls_log
    assert "/v1/secret/data/infra/proxmox/opentofu" in calls_log
    assert "/v1/auth/token/revoke-self" in calls_log
    assert "hvs.ephemeral_token_test" in calls_log  # passed via stdin config, not argv
    assert "--config -" in calls_log
    # Secret ID must appear in STDIN only, never before " | STDIN=" (argv).
    login_line = next(line for line in calls_log.splitlines() if "/v1/auth/approle/login" in line)
    argv_part, stdin_part = login_line.split(" | STDIN=", 1)
    assert "test-secret-id" not in argv_part
    assert "test-secret-id" in stdin_part

    # Non-zero tofu exit code is propagated and token revocation still runs.
    log_file.write_text("", encoding="utf-8")
    fail_proc = subprocess.run(
        [BASH, str(TOFU_WRAPPER), "apply", "main.tfplan"],
        env={**base_env, "TEST_TOFU_RC": "42"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 42
    assert "/v1/auth/token/revoke-self" in log_file.read_text(encoding="utf-8")

    # Rejects plaintext HTTP BAO_ADDR and invalid secret paths.
    http_proc = subprocess.run(
        [BASH, str(TOFU_WRAPPER), "plan"],
        env={**base_env, "BAO_ADDR": "http://bao.example.internal"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert http_proc.returncode != 0
    assert "https://" in http_proc.stderr

    bad_path_proc = subprocess.run(
        [BASH, str(TOFU_WRAPPER), "plan"],
        env={**base_env, "BAO_PROXMOX_SECRET_PATH": "secret/../sys/seal"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_path_proc.returncode != 0
    assert os.path.exists(TOFU_WRAPPER)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("ssh-client-signer", "ssh-client-signer"),
        ("/infra/ssh-client-signer/", "infra/ssh-client-signer"),
    ],
)
def test_validate_ssh_ca_mount(raw: str, expected: str) -> None:
    assert openbao.validate_ssh_ca_mount(raw) == expected


@pytest.mark.parametrize(
    "bad",
    ["", "   ", "../sys", "ssh/../auth", "-mount", "a?b=1", "a#frag", "bad space", "a\\b", "a\x00b"],
)
def test_validate_ssh_ca_mount_rejects_invalid(bad: str) -> None:
    with pytest.raises(ValueError):
        openbao.validate_ssh_ca_mount(bad)


@pytest.mark.parametrize("bad_role", ["", "a/b", "..", "-role", "bad role", "role\x00"])
def test_validate_ssh_ca_role_rejects_invalid(bad_role: str) -> None:
    with pytest.raises(ValueError):
        openbao.validate_ssh_ca_role(bad_role)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("30s", 30.0), ("5m", 300.0), ("1h", 3600.0)],
)
def test_parse_ssh_ttl_seconds(raw: str, expected: float) -> None:
    assert openbao.parse_ssh_ttl_seconds(raw) == expected


@pytest.mark.parametrize("bad_ttl", ["", "0m", "5d", "abc", "-5m", "10000s"])
def test_parse_ssh_ttl_seconds_rejects_invalid(bad_ttl: str) -> None:
    with pytest.raises(ValueError):
        openbao.parse_ssh_ttl_seconds(bad_ttl)


def test_sign_ssh_public_key_and_403_retry(monkeypatch) -> None:
    pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItestpubkey infra-agent-mcp-ephemeral"
    signed_cert = "ssh-ed25519-cert-v01@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAItestcert"

    calls: list[tuple[str, str, str | None, dict[str, object] | None]] = []
    client = openbao.OpenBaoClient(_make_config())
    responses: list[object] = [
        _FakeResponse({"auth": {"client_token": "tok-1", "lease_duration": 100, "renewable": False}}),
        urllib.error.HTTPError(
            "https://bao.example.internal/v1/ssh-client-signer/sign/infra-agent-mcp",
            403,
            "Forbidden",
            {},  # type: ignore[arg-type]
            io.BytesIO(b'{"errors":["denied body-leak"]}'),
        ),
        _FakeResponse({"auth": {"client_token": "tok-2", "lease_duration": 100, "renewable": False}}),
        _FakeResponse(
            {
                "lease_duration": 240,
                "data": {"signed_key": signed_cert + "\n", "serial_number": "12345"},
            }
        ),
    ]

    def fake_open(req, timeout=10.0):
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        calls.append((req.get_method(), req.full_url, req.get_header("X-vault-token"), body))
        nxt = responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    monkeypatch.setattr(client._opener, "open", fake_open)
    cert = asyncio.run(client.sign_ssh_public_key(pubkey, ttl="5m"))
    assert cert.signed_key == signed_cert + "\n"
    assert cert.serial_number == "12345"
    assert cert.ttl_s == 240.0
    assert calls[1][1].endswith("/v1/ssh-client-signer/sign/infra-agent-mcp")
    assert calls[3][2] == "tok-2"
    assert calls[3][3] == {
        "public_key": pubkey,
        "valid_principals": "ai-agent",
        "ttl": "5m",
    }


def test_sign_ssh_public_key_rejects_bad_response_and_bad_key(monkeypatch) -> None:
    pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItestpubkey mcp"
    client = openbao.OpenBaoClient(_make_config())

    with pytest.raises(openbao.OpenBaoError, match="single-line OpenSSH"):
        client.sign_ssh_public_key_sync(pubkey + "\nextra-line")

    responses: list[object] = [
        _FakeResponse({"auth": {"client_token": "tok-1", "lease_duration": 100, "renewable": False}}),
        _FakeResponse({"data": {"signed_key": "not-a-cert"}}),
    ]

    def fake_open(req, timeout=10.0):
        return responses.pop(0)

    monkeypatch.setattr(client._opener, "open", fake_open)
    with pytest.raises(openbao.OpenBaoError, match="missing valid signed_key"):
        client.sign_ssh_public_key_sync(pubkey)
