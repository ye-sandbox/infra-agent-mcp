"""Hermetic unit tests for ephemeral OpenBao SSH CA certificate handling in ssh.py."""

from __future__ import annotations

import asyncio
import stat
from pathlib import Path

import pytest

from infra_agent_mcp import openbao, ssh
from infra_agent_mcp.policy import HostConfig


class _FakeSigner:
    def __init__(self, ttl_s: float = 300.0, error: Exception | None = None) -> None:
        self.ttl_s = ttl_s
        self.error = error
        self.calls: list[dict[str, str]] = []

    async def sign_ssh_public_key(
        self,
        public_key: str,
        *,
        mount: str,
        role: str,
        valid_principals: str,
        ttl: str,
    ) -> openbao.SignedSSHCert:
        self.calls.append(
            {
                "public_key": public_key,
                "mount": mount,
                "role": role,
                "valid_principals": valid_principals,
                "ttl": ttl,
            }
        )
        if self.error is not None:
            raise self.error
        return openbao.SignedSSHCert(
            signed_key="ssh-ed25519-cert-v01@openssh.com AAAAC3NzaC1lZDI1NTE5AAAAItestcert\n",
            serial_number=str(len(self.calls)),
            ttl_s=self.ttl_s,
        )


def test_ssh_ca_disabled_by_default(monkeypatch) -> None:
    ssh.reset_ssh_ca_cache()
    monkeypatch.delenv("INFRA_AGENT_SSH_CA_ROLE", raising=False)
    assert asyncio.run(ssh.get_ssh_ca_identity_args()) == []


def test_ssh_ca_generates_caches_rotates_and_cleans_up(monkeypatch) -> None:
    ssh.reset_ssh_ca_cache()
    clock = {"now": 100.0}
    monkeypatch.setattr(ssh.time, "monotonic", lambda: clock["now"])
    monkeypatch.setenv("INFRA_AGENT_SSH_CA_ROLE", "infra-agent-mcp")
    monkeypatch.setenv("INFRA_AGENT_SSH_CA_MOUNT", "ssh-client-signer")
    monkeypatch.setenv("INFRA_AGENT_SSH_CA_TTL", "5m")
    monkeypatch.setenv("INFRA_AGENT_SSH_CA_PRINCIPAL", "ai-agent")

    signer = _FakeSigner(ttl_s=300.0)
    try:
        args1 = asyncio.run(ssh.get_ssh_ca_identity_args(client=signer))  # type: ignore[arg-type]
        assert args1[0] == "-i"
        assert args1[2] == "-o" and args1[3].startswith("CertificateFile=")
        assert args1[4:] == ["-o", "IdentitiesOnly=yes"]
        assert len(signer.calls) == 1
        assert signer.calls[0]["public_key"].startswith("ssh-ed25519 ")
        assert signer.calls[0]["valid_principals"] == "ai-agent"

        key_path = Path(args1[1])
        cert_path = Path(args1[3].split("=", 1)[1])
        tmpdir = key_path.parent
        assert stat.S_IMODE(tmpdir.stat().st_mode) == 0o700
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(cert_path.stat().st_mode) == 0o600

        # Within 80% TTL -> reused without re-signing.
        clock["now"] = 200.0
        args2 = asyncio.run(ssh.get_ssh_ca_identity_args(client=signer))  # type: ignore[arg-type]
        assert args2 == args1
        assert len(signer.calls) == 1

        # Within skew window (>= 340s for 300s TTL with 60s skew) -> rotated and old dir wiped.
        clock["now"] = 345.0
        args3 = asyncio.run(ssh.get_ssh_ca_identity_args(client=signer))  # type: ignore[arg-type]
        assert args3 != args1
        assert len(signer.calls) == 2
        assert not tmpdir.exists()
        new_tmpdir = Path(args3[1]).parent
        assert new_tmpdir.exists()
    finally:
        ssh.reset_ssh_ca_cache()
    assert not new_tmpdir.exists()


def test_ssh_ca_failure_cleans_temp_dir(monkeypatch) -> None:
    ssh.reset_ssh_ca_cache()
    created: list[Path] = []
    orig_create = ssh._create_ephemeral_ssh_dir

    def tracking_create() -> Path:
        p = orig_create()
        created.append(p)
        return p

    monkeypatch.setattr(ssh, "_create_ephemeral_ssh_dir", tracking_create)
    monkeypatch.setenv("INFRA_AGENT_SSH_CA_ROLE", "infra-agent-mcp")
    signer = _FakeSigner(error=openbao.OpenBaoError("sign denied"))
    try:
        with pytest.raises(openbao.OpenBaoError, match="sign denied"):
            asyncio.run(ssh.get_ssh_ca_identity_args(client=signer))  # type: ignore[arg-type]
        assert len(created) == 1
        assert not created[0].exists()
    finally:
        ssh.reset_ssh_ca_cache()


def test_run_remote_passes_ca_identity_args(monkeypatch, tmp_path: Path) -> None:
    captured: list[tuple[str, ...]] = []
    key_file = tmp_path / "id_ed25519"
    cert_file = tmp_path / "id_ed25519-cert.pub"

    class _FakeProc:
        returncode = 0

        async def communicate(self, payload=None):
            return b"ok\n", b""

    async def fake_exec(*args, **kwargs):
        captured.append(tuple(str(a) for a in args))
        return _FakeProc()

    async def fake_ca_args():
        return [
            "-i",
            str(key_file),
            "-o",
            f"CertificateFile={cert_file}",
            "-o",
            "IdentitiesOnly=yes",
        ]

    monkeypatch.setattr(ssh.asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(ssh, "get_ssh_ca_identity_args", fake_ca_args)

    cfg = HostConfig(name="h1", ssh_host="ai-agent@192.0.2.10", tier="operational")
    out = asyncio.run(ssh.run_remote(cfg, "vitals"))
    assert out == "ok\n"
    cmd = captured[0]
    assert "-i" in cmd and str(key_file) in cmd
    assert f"CertificateFile={cert_file}" in cmd
    assert "IdentitiesOnly=yes" in cmd
