"""Unit tests for the zero-token infra-agent-check cron pre-check CLI."""

from __future__ import annotations

import asyncio
import json

from infra_agent_mcp import check

HOSTS_YAML = """
hosts:
  worker:
    ssh_host: worker-ssh
    tier: operational
    allowed_stacks: [app]
  pve:
    ssh_host: pve-ssh
    tier: operational
"""

HEALTHY_TRIAGE = (
    b"=== FAILED CONTAINERS (restarting/exited) ===\n\n"
    b"=== UNHEALTHY CONTAINERS ===\n\n"
    b"=== RUNNING CONTAINERS ===\nrunning: 4 containers (pass verbose=True to list)\n"
    b"=== FAILED SYSTEMD UNITS ===\nUNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n"
    b"=== FAILED TIMERS ===\nUNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n"
    b"=== RECENT OOM KILLS (24h) ===\n-- No entries --\n"
)

DEGRADED_TRIAGE = (
    b"=== FAILED CONTAINERS (restarting/exited) ===\n"
    b"api\tRestarting (1) 1 minute ago\trestarting\n"
    b"=== UNHEALTHY CONTAINERS ===\n\n"
    b"=== RUNNING CONTAINERS ===\nrunning: 3 containers (pass verbose=True to list)\n"
    b"=== FAILED SYSTEMD UNITS ===\nUNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n"
    b"=== FAILED TIMERS ===\nUNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n"
    b"=== RECENT OOM KILLS (24h) ===\n-- No entries --\n"
)


class _FakeProc:
    def __init__(self, out: bytes = b"", err: bytes = b"", rc: int = 0) -> None:
        self._out = out
        self._err = err
        self.returncode = rc

    async def communicate(self, input=None):  # noqa: A002
        return self._out, self._err


def _mock_ssh(monkeypatch, handler):
    async def fake_exec(*cmd, **kwargs):
        return handler(cmd[-2], cmd[-1])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)


def test_healthy_fleet_emits_wake_agent_false(monkeypatch, tmp_path) -> None:
    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(HOSTS_YAML)
    state_file = tmp_path / "state.json"

    def handler(ssh_host: str, remote_cmd: str) -> _FakeProc:
        if remote_cmd == "triage":
            return _FakeProc(HEALTHY_TRIAGE)
        if remote_cmd.startswith("stack-updates "):
            return _FakeProc(b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t2/2\tsynced\tin-sync\tok\n")
        raise AssertionError(f"Unexpected cmd: {ssh_host} {remote_cmd}")

    _mock_ssh(monkeypatch, handler)

    res = asyncio.run(check.run_check(cfg, state_file=state_file, now_ts=1000))
    assert res == {"wakeAgent": False}
    assert state_file.is_file()


def test_deduplication_cooldown_and_recovery(monkeypatch, tmp_path) -> None:
    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(HOSTS_YAML)
    state_file = tmp_path / "state.json"
    triage_payload = {"worker": DEGRADED_TRIAGE}

    def handler(ssh_host: str, remote_cmd: str) -> _FakeProc:
        if remote_cmd == "triage":
            return _FakeProc(triage_payload["worker"] if ssh_host == "worker-ssh" else HEALTHY_TRIAGE)
        if remote_cmd.startswith("stack-updates "):
            return _FakeProc(
                b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t1/2\tbehind(a->b)\tin-sync\tdegraded\n"
            )
        raise AssertionError(f"Unexpected cmd: {ssh_host} {remote_cmd}")

    _mock_ssh(monkeypatch, handler)

    # Initial failure wakes the agent.
    r1 = asyncio.run(check.run_check(cfg, state_file=state_file, cooldown_seconds=3600, now_ts=1000))
    assert r1["wakeAgent"] is True
    assert len(r1["new_findings"]) == 2
    assert r1["recurring_findings"] == []

    # Same failures within cooldown are suppressed (0 tokens).
    r2 = asyncio.run(check.run_check(cfg, state_file=state_file, cooldown_seconds=3600, now_ts=2000))
    assert r2 == {"wakeAgent": False}

    # After cooldown expires, recurring findings wake the agent again.
    r3 = asyncio.run(check.run_check(cfg, state_file=state_file, cooldown_seconds=3600, now_ts=5000))
    assert r3["wakeAgent"] is True
    assert r3["new_findings"] == []
    assert len(r3["recurring_findings"]) == 2

    # Once recovered, state clears so a later regression alerts immediately.
    triage_payload["worker"] = HEALTHY_TRIAGE
    r4 = asyncio.run(
        check.run_check(
            cfg,
            state_file=state_file,
            host_names=["pve"],
            cooldown_seconds=3600,
            now_ts=5100,
        )
    )
    assert r4 == {"wakeAgent": False}

    triage_payload["worker"] = DEGRADED_TRIAGE
    r5 = asyncio.run(check.run_check(cfg, state_file=state_file, cooldown_seconds=3600, now_ts=5200))
    assert r5["wakeAgent"] is True
    assert len(r5["new_findings"]) == 2


def test_network_baseline_and_new_socket_detection(monkeypatch, tmp_path, capsys) -> None:
    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(HOSTS_YAML)
    state_file = tmp_path / "state.json"
    sockets = {
        "lines": (
            b"=== LISTENING SOCKETS (ss -tulpn) ===\n"
            b"Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
            b'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=101,fd=3))\n'
        )
    }

    def handler(ssh_host: str, remote_cmd: str) -> _FakeProc:
        if remote_cmd == "triage":
            return _FakeProc(HEALTHY_TRIAGE)
        if remote_cmd.startswith("stack-updates "):
            return _FakeProc(b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t2/2\tsynced\tin-sync\tok\n")
        if remote_cmd == "network-status":
            return _FakeProc(sockets["lines"])
        raise AssertionError(f"Unexpected cmd: {ssh_host} {remote_cmd}")

    _mock_ssh(monkeypatch, handler)

    # Seed baseline via CLI --init-baseline.
    rc = check.main(
        ["--hosts", str(cfg), "--state-file", str(state_file), "--network", "--init-baseline"]
    )
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == {"wakeAgent": False}

    # Changing PID/FD on the same port must NOT wake the agent.
    sockets["lines"] = (
        b"=== LISTENING SOCKETS (ss -tulpn) ===\n"
        b'tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=999,fd=8))\n'
    )
    rc = check.main(["--hosts", str(cfg), "--state-file", str(state_file), "--network"])
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == {"wakeAgent": False}

    # Opening a new port DOES wake the agent.
    sockets["lines"] += b'tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:(("app",pid=22,fd=4))\n'
    rc = check.main(["--hosts", str(cfg), "--state-file", str(state_file), "--network", "--dry-run"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["wakeAgent"] is True
    assert any(f["kind"] == "listening_socket" and "8080" in f["target"] for f in payload["new_findings"])


def test_redacts_secrets_and_reports_config_errors(monkeypatch, tmp_path) -> None:
    missing_cfg = tmp_path / "missing.yaml"
    res = asyncio.run(check.run_check(missing_cfg, state_file=tmp_path / "s.json", now_ts=100))
    assert res["wakeAgent"] is True
    assert res["status"] == "config_error"

    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(HOSTS_YAML)

    def handler(ssh_host: str, remote_cmd: str) -> _FakeProc:
        if remote_cmd == "triage":
            return _FakeProc(b"", b"auth error TOKEN=super_secret_123", rc=255)
        if remote_cmd.startswith("stack-updates "):
            return _FakeProc(b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t2/2\tsynced\tin-sync\tok\n")
        raise AssertionError(f"Unexpected cmd: {ssh_host} {remote_cmd}")

    _mock_ssh(monkeypatch, handler)
    res2 = asyncio.run(check.run_check(cfg, state_file=tmp_path / "s2.json", dry_run=True, now_ts=100))
    assert res2["wakeAgent"] is True
    assert "super_secret_123" not in json.dumps(res2)
    assert "[REDACTED]" in json.dumps(res2)
