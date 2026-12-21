import asyncio

import pytest

from infra_agent_mcp import server
from infra_agent_mcp.policy import PolicyError

HOSTS = """
hosts:
  worker:
    ssh_host: worker-ssh
    tier: operational
    allowed_stacks: [app]
    allowed_units: [docker]
    allowed_containers: [web]
    restart_units: [docker]
    allowed_vmids: [101]
    allowed_stack_roots: [apps]
    allowed_repo_prefixes: ['git@github.com:org/']
    stack_repos:
      app: git@github.com:org/app.git
    role: app
    tags: [docker]
  core:
    ssh_host: core-ssh
    tier: critical
    allowed_stacks: [mon]
    restart_units: [docker]
    allowed_stack_roots: [apps]
    allowed_repo_prefixes: ['git@github.com:org/']
    stack_repos:
      mon: git@github.com:org/mon.git
  vault:
    ssh_host: vault-ssh
    tier: sensitive
    allowed_stacks: [vw]
    allowed_units: [vector]
"""


class FakeProc:
    def __init__(self, out=b"", err=b"", rc=0, hang=False):
        self._out, self._err, self.returncode, self._hang = out, err, rc, hang
        self.killed = False
        self.stdin_received = None

    async def communicate(self, input=None):
        self.stdin_received = input
        if self._hang:
            await asyncio.sleep(10)
        return self._out, self._err

    def kill(self):
        self.killed = True

    async def wait(self):
        return self.returncode


@pytest.fixture
def ssh(monkeypatch, tmp_path):
    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(HOSTS)
    monkeypatch.setattr(server, "_DEFAULT_CONFIG", cfg)
    monkeypatch.setenv("INFRA_AGENT_REGISTRY_AUTH", "0")
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / "no-docker"))
    state = {"proc": FakeProc(b"ok"), "calls": [], "stdin_modes": []}

    async def fake_exec(*cmd, **kwargs):
        state["calls"].append(list(cmd))
        state["stdin_modes"].append(kwargs.get("stdin"))
        if isinstance(state["proc"], Exception):
            raise state["proc"]
        return state["proc"]

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    return state


def run(coro):
    return asyncio.run(coro)


def test_list_hosts(ssh) -> None:
    names = {h["name"] for h in run(server.list_hosts())}
    assert names == {"worker", "core", "vault"}


def test_vitals_builds_hardened_ssh_command(ssh) -> None:
    assert run(server.host_vitals("worker")) == "ok"
    cmd = ssh["calls"][0]
    assert cmd[0] == "ssh" and cmd[-2:] == ["worker-ssh", "vitals"]
    for flag in ("-T", "ClearAllForwardings=yes", "ServerAliveInterval=15", "BatchMode=yes"):
        assert flag in cmd


def test_unknown_host(ssh) -> None:
    with pytest.raises(PolicyError, match="Configured: core, vault, worker"):
        run(server.host_vitals("nope"))


def test_triage(ssh) -> None:
    run(server.service_triage("worker"))
    assert ssh["calls"][0][-1] == "triage"
    run(server.service_triage("worker", verbose=True))
    assert ssh["calls"][1][-1] == "triage verbose"


def test_ssh_failure_and_redaction(ssh) -> None:
    ssh["proc"] = FakeProc(b"", b"DB_PASSWORD=hunter2", rc=255)
    with pytest.raises(RuntimeError, match=r"exit 255") as ei:
        run(server.host_vitals("worker"))
    assert "hunter2" not in str(ei.value)


def test_timeout_kills_process(ssh, monkeypatch) -> None:
    monkeypatch.setattr(server, "_SSH_TIMEOUT_S", 0.05)
    ssh["proc"] = FakeProc(hang=True)
    with pytest.raises(RuntimeError, match="Timed out"):
        run(server.host_vitals("worker"))
    assert ssh["proc"].killed


def test_ssh_missing(ssh) -> None:
    ssh["proc"] = FileNotFoundError()
    with pytest.raises(RuntimeError, match="openssh-client"):
        run(server.host_vitals("worker"))


def test_truncation(ssh, monkeypatch) -> None:
    monkeypatch.setenv("INFRA_AGENT_MAX_OUTPUT_CHARS", "10")
    ssh["proc"] = FakeProc(b"x" * 50)
    out = run(server.host_vitals("worker"))
    assert out.startswith("x" * 10) and "[output truncated: 40 of 50" in out


def test_service_logs_policies(ssh) -> None:
    run(server.service_logs("worker", "web", "docker", lines=9999))
    assert ssh["calls"][-1][-1] == "docker-logs web 500"
    with pytest.raises(PolicyError, match="allowed_containers"):
        run(server.service_logs("worker", "db", "docker"))
    run(server.service_logs("worker", "docker", "journal", 5))
    assert ssh["calls"][-1][-1] == "journal docker 5"
    with pytest.raises(PolicyError, match="allowed_units"):
        run(server.service_logs("worker", "ssh", "journal"))
    # Empty allowed_units permits any valid unit in facilitator mode
    run(server.service_logs("core", "docker", "journal"))
    assert ssh["calls"][-1][-1] == "journal docker 50"
    with pytest.raises(PolicyError):
        run(server.service_logs("worker", "--follow", "docker"))


def test_stack_logs_and_plan(ssh) -> None:
    run(server.stack_logs("worker", "app", 0))
    assert ssh["calls"][-1][-1] == "stack-logs app 1"
    run(server.stack_plan("worker", "app"))
    assert ssh["calls"][-1][-1] == "stack-plan app"
    with pytest.raises(PolicyError, match="allowed: app"):
        run(server.stack_plan("worker", "other"))


def test_stack_apply_tiers(ssh) -> None:
    run(server.stack_apply("worker", "app", "up"))
    assert ssh["calls"][-1][-1] == "stack-apply app up"
    run(server.stack_apply("core", "mon", "restart"))
    assert ssh["calls"][-1][-1] == "stack-apply mon restart"
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.stack_apply("vault", "vw", "restart", confirm=True))


def test_stack_apply_pull_up_and_docker_prune(ssh) -> None:
    run(server.stack_apply("worker", "app", "pull-up"))
    assert ssh["calls"][-1][-1] == "stack-apply app pull-up"
    run(server.docker_prune("worker"))
    assert ssh["calls"][-1][-1] == "docker-prune"
    run(server.docker_prune("core"))
    assert ssh["calls"][-1][-1] == "docker-prune"
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.docker_prune("vault", confirm=True))


def test_journal_vacuum_tool_and_tiers(ssh) -> None:
    run(server.journal_vacuum("worker", vacuum_time="7d"))
    assert ssh["calls"][-1][-1] == "journal-vacuum time=7d"
    run(server.journal_vacuum("worker", vacuum_size="500M"))
    assert ssh["calls"][-1][-1] == "journal-vacuum size=500M"
    run(server.journal_vacuum("worker", vacuum_time="14d", vacuum_size="1G"))
    assert ssh["calls"][-1][-1] == "journal-vacuum time=14d size=1G"
    with pytest.raises(PolicyError, match="requires at least one"):
        run(server.journal_vacuum("worker"))
    with pytest.raises(PolicyError, match="Invalid vacuum_time"):
        run(server.journal_vacuum("worker", vacuum_time="1s"))
    run(server.journal_vacuum("core", vacuum_time="7d"))
    assert ssh["calls"][-1][-1] == "journal-vacuum time=7d"
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.journal_vacuum("vault", vacuum_time="7d", confirm=True))


def test_os_updates_and_security_upgrade_tools(ssh, monkeypatch, tmp_path) -> None:
    run(server.os_updates("worker"))
    assert ssh["calls"][-1][-1] == "os-updates"
    run(server.os_updates("vault"))
    assert ssh["calls"][-1][-1] == "os-updates"

    timeouts: list[float | None] = []
    orig_wait_for = asyncio.wait_for

    async def spy_wait_for(aw, *args, **kwargs):
        timeouts.append(args[0] if args else kwargs.get("timeout"))
        return await orig_wait_for(aw, *args, **kwargs)

    monkeypatch.setattr(asyncio, "wait_for", spy_wait_for)
    run(server.os_security_upgrade("worker"))
    assert ssh["calls"][-1][-1] == "os-security-upgrade"
    assert timeouts[-1] == server._SSH_BUILD_TIMEOUT_S

    run(server.os_security_upgrade("core"))
    assert ssh["calls"][-1][-1] == "os-security-upgrade"
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.os_security_upgrade("vault", confirm=True))

    # Snapshot gate when pve_host + pve_vmid are configured
    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(
        """
hosts:
  pve-node:
    ssh_host: pve-ssh
    tier: operational
    allowed_vmids: [101]
  worker:
    ssh_host: worker-ssh
    tier: operational
    pve_host: pve-node
    pve_vmid: 101
    snapshot_max_age_hours: 2
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(server, "_DEFAULT_CONFIG", cfg)
    from datetime import datetime, timedelta
    from zoneinfo import ZoneInfo

    tz = ZoneInfo("America/Sao_Paulo")
    now = datetime.now(tz)
    stale_ts = (now - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M:%S")
    fresh_ts = (now - timedelta(minutes=20)).strftime("%Y-%m-%d %H:%M:%S")

    monkeypatch.setenv("INFRA_AGENT_REQUIRE_SNAPSHOT", "1")
    ssh["proc"] = FakeProc(f" `-> agent-old     {stale_ts}    stale\n".encode())
    with pytest.raises(PolicyError, match="recent 'agent-\\*' snapshot"):
        run(server.os_security_upgrade("worker"))

    ssh["proc"] = FakeProc(f" `-> agent-fresh   {fresh_ts}    fresh\n".encode())
    run(server.os_security_upgrade("worker"))
    assert ssh["calls"][-2][-1] == "pve-snapshot-list 101"
    assert ssh["calls"][-1][-1] == "os-security-upgrade"


def test_stack_apply_new_actions_down_gate_and_timeouts(ssh, monkeypatch) -> None:
    timeouts: list[float | None] = []
    orig_wait_for = asyncio.wait_for

    async def spy_wait_for(aw, *args, **kwargs):
        timeouts.append(args[0] if args else kwargs.get("timeout"))
        return await orig_wait_for(aw, *args, **kwargs)

    monkeypatch.setattr(asyncio, "wait_for", spy_wait_for)

    for action in ("build", "up-build", "deploy"):
        run(server.stack_apply("worker", "app", action))
        assert ssh["calls"][-1][-1] == f"stack-apply app {action}"
        assert timeouts[-1] == 180

    run(server.stack_apply("worker", "app", "up"))
    assert timeouts[-1] == 60

    run(server.stack_apply("worker", "app", "down"))
    assert ssh["calls"][-1][-1] == "stack-apply app down"
    assert timeouts[-1] == 60

    run(server.stack_apply("core", "mon", "deploy"))
    assert ssh["calls"][-1][-1] == "stack-apply mon deploy"
    assert timeouts[-1] == 180

    with pytest.raises(PolicyError, match="sensitive"):
        run(server.stack_apply("vault", "vw", "down", confirm=True))


def test_run_remote_explicit_timeout_override(ssh) -> None:
    ssh["proc"] = FakeProc(hang=True)
    cfg = server._get_host("worker")
    with pytest.raises(RuntimeError, match="Timed out after 0.05s"):
        run(server._run_remote(cfg, "stack-apply app deploy", timeout_s=0.05))
    assert ssh["proc"].killed


def test_unit_restart(ssh) -> None:
    run(server.unit_restart("worker", "docker"))
    assert ssh["calls"][-1][-1] == "unit-restart docker"
    run(server.unit_restart("core", "docker"))
    assert ssh["calls"][-1][-1] == "unit-restart docker"
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.unit_restart("vault", "vector", confirm=True))


def test_annotations_and_instructions() -> None:
    tools = {t.name: t for t in run(server.mcp.list_tools())}
    read_only = (
        "list_hosts", "host_vitals", "os_updates", "service_triage", "service_logs",
        "unit_status", "stack_logs", "stack_plan", "stack_updates", "pve_status",
        "pve_template_list", "pve_snapshot_list", "pve_notes_get", "pve_tags_get", "host_network",
    )
    for name in read_only:
        assert tools[name].annotations.readOnlyHint is True
    for name in (
        "stack_apply", "stack_bootstrap", "stack_sync", "unit_restart", "pve_guest_action",
        "pve_snapshot_action", "pve_snapshot_gc", "pve_notes_set", "pve_tags_set", "docker_prune",
        "journal_vacuum", "os_security_upgrade", "self_update",
    ):
        a = tools[name].annotations
        assert a.readOnlyHint is False and a.destructiveHint is True and a.idempotentHint is False
    assert "list_hosts" in server.mcp.instructions
    assert "Proxmox tags" in server.mcp.instructions


def test_log_truncation_keeps_tail(ssh, monkeypatch) -> None:
    monkeypatch.setenv("INFRA_AGENT_MAX_OUTPUT_CHARS", "10")
    ssh["proc"] = FakeProc(b"a" * 40 + b"NEWESTLINE")
    out = run(server.stack_logs("worker", "app", 5))
    assert out.endswith("NEWESTLINE") and "[output truncated: 40 of 50" in out


def test_list_hosts_containers_scope(ssh) -> None:
    scopes = {h["name"]: h["containers_scope"] for h in run(server.list_hosts())}
    assert set(scopes.values()) <= {"allowlist", "any"} and "allowlist" in scopes.values()


def test_list_hosts_exposes_role_and_tags(ssh) -> None:
    worker = next(h for h in run(server.list_hosts()) if h["name"] == "worker")
    assert worker["role"] == "app" and worker["tags"] == ["docker"]


def test_list_hosts_exposes_allowed_vmids(ssh) -> None:
    hosts = {h["name"]: h for h in run(server.list_hosts())}
    assert hosts["worker"]["allowed_vmids"] == [101]
    assert hosts["core"]["allowed_vmids"] == []


def test_unit_status_policy(ssh) -> None:
    run(server.unit_status("worker", "docker"))
    assert ssh["calls"][-1][-1] == "unit-status docker"
    with pytest.raises(PolicyError, match="allowed_units"):
        run(server.unit_status("worker", "ssh"))
    with pytest.raises(PolicyError):
        run(server.unit_status("worker", "a;b"))


def test_host_network_command(ssh) -> None:
    run(server.host_network("worker"))
    assert ssh["calls"][-1][-1] == "network-status"
    run(server.host_network("worker", include_firewall=True))
    assert ssh["calls"][-1][-1] == "network-status firewall"


def test_pve_status_command(ssh) -> None:
    run(server.pve_status("worker"))
    assert ssh["calls"][-1][-1] == "pve-status"


def test_pve_template_list_command_validation_and_redaction(ssh) -> None:
    ssh["proc"] = FakeProc(b"--- vmid 9000 ---\n  name: tmpl\nDB_PASSWORD=hunter2\n")
    out = run(server.pve_template_list("worker"))
    assert ssh["calls"][-1][-1] == "pve-template-list"
    assert "DB_PASSWORD=[REDACTED]" in out and "hunter2" not in out

    # Optional storage argument and sensitive tier read-only execution.
    run(server.pve_template_list("vault", "local"))
    assert ssh["calls"][-1][-1] == "pve-template-list local"
    run(server.pve_template_list("vault"))
    assert ssh["calls"][-1][-1] == "pve-template-list"

    before = len(ssh["calls"])
    for bad in ("-bad", "a..b", "a/b", " "):
        with pytest.raises(PolicyError, match="Invalid storage"):
            run(server.pve_template_list("worker", bad))
    assert len(ssh["calls"]) == before


def test_pve_guest_action_policy_and_command(ssh) -> None:
    run(server.pve_guest_action("worker", 101, "start"))
    assert ssh["calls"][-1][-1] == "pve-guest 101 start"
    run(server.pve_guest_action("worker", 101, "stop"))
    assert ssh["calls"][-1][-1] == "pve-guest 101 stop"
    with pytest.raises(PolicyError, match="allowed_vmids"):
        run(server.pve_guest_action("worker", 102, "start", confirm=True))
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.pve_guest_action("vault", 101, "start", confirm=True))


def test_pve_snapshot_list_command_and_validation(ssh) -> None:
    run(server.pve_snapshot_list("worker", 101))
    assert ssh["calls"][-1][-1] == "pve-snapshot-list 101"
    # Read-only: allowed on sensitive hosts as well.
    run(server.pve_snapshot_list("vault", 205))
    assert ssh["calls"][-1][-1] == "pve-snapshot-list 205"
    with pytest.raises(PolicyError, match="Invalid vmid"):
        run(server.pve_snapshot_list("worker", 5))


def test_pve_snapshot_action_policy_and_command(ssh) -> None:
    run(server.pve_snapshot_action("worker", 101, "create", "agent-20261202-patch"))
    assert ssh["calls"][-1][-1] == "pve-snapshot 101 create agent-20261202-patch"
    with pytest.raises(PolicyError, match="agent-"):
        run(server.pve_snapshot_action("worker", 101, "create", "manual-snap", confirm=True))
    run(server.pve_snapshot_action("worker", 101, "rollback", "manual-snap"))
    assert ssh["calls"][-1][-1] == "pve-snapshot 101 rollback manual-snap"
    run(server.pve_snapshot_action("worker", 101, "delete", "agent-20261202-patch"))
    assert ssh["calls"][-1][-1] == "pve-snapshot 101 delete agent-20261202-patch"
    with pytest.raises(PolicyError, match="agent-"):
        run(server.pve_snapshot_action("worker", 101, "delete", "manual-snap", confirm=True))
    with pytest.raises(PolicyError, match="allowed_vmids"):
        run(server.pve_snapshot_action("worker", 102, "create", "agent-pre", confirm=True))
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.pve_snapshot_action("vault", 101, "create", "agent-pre", confirm=True))


def test_pve_snapshot_gc_policy_and_command(ssh) -> None:
    run(server.pve_snapshot_gc("worker", 101, keep=2))
    assert ssh["calls"][-1][-1] == "pve-snapshot-gc 101 2"
    with pytest.raises(PolicyError, match="Invalid keep count"):
        run(server.pve_snapshot_gc("worker", 101, keep=0, confirm=True))
    with pytest.raises(PolicyError, match="allowed_vmids"):
        run(server.pve_snapshot_gc("worker", 102, keep=2, confirm=True))
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.pve_snapshot_gc("vault", 101, keep=2, confirm=True))


def test_pve_notes_get_decodes_and_redacts(ssh) -> None:
    ssh["proc"] = FakeProc(b"# VM 101%0ADB_PASSWORD%3Dhunter2%0ARole%3A%20app\n")
    out = run(server.pve_notes_get("worker", 101))
    assert ssh["calls"][-1][-1] == "pve-notes-get 101"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.DEVNULL
    assert out == "# VM 101\nDB_PASSWORD=[REDACTED]\nRole: app"
    assert "hunter2" not in out
    # Read-only: allowed on sensitive hosts.
    run(server.pve_notes_get("vault", 101))
    assert ssh["calls"][-1][-1] == "pve-notes-get 101"
    with pytest.raises(PolicyError, match="Invalid vmid"):
        run(server.pve_notes_get("worker", 5))


def test_pve_notes_set_stdin_and_policy(ssh) -> None:
    notes = "# VM 101\n- OS: Debian 12\n"
    run(server.pve_notes_set("worker", 101, notes))
    assert ssh["calls"][-1][-1] == "pve-notes-set 101"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.PIPE
    assert ssh["proc"].stdin_received == notes.encode("utf-8")

    before = len(ssh["calls"])
    with pytest.raises(PolicyError, match="secrets"):
        run(server.pve_notes_set("worker", 101, "DB_PASSWORD=hunter2"))
    with pytest.raises(PolicyError, match="16384"):
        run(server.pve_notes_set("worker", 101, "x" * 16_385))
    with pytest.raises(PolicyError, match="allowed_vmids"):
        run(server.pve_notes_set("worker", 102, notes))
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.pve_notes_set("vault", 101, notes, confirm=True))
    assert len(ssh["calls"]) == before


def test_pve_tags_get_and_set(ssh, monkeypatch) -> None:
    ssh["proc"] = FakeProc(b"docker;operational\n")
    out = run(server.pve_tags_get("worker", 101))
    assert ssh["calls"][-1][-1] == "pve-tags-get 101"
    assert out == "docker;operational"
    # Read-only: allowed on sensitive hosts.
    run(server.pve_tags_get("vault", 101))
    assert ssh["calls"][-1][-1] == "pve-tags-get 101"

    # Standard (facilitator) mode dispatches directly without extra pre-check.
    monkeypatch.setenv("INFRA_AGENT_MODE", "standard")
    run(server.pve_tags_set("worker", 101, ["apps", "docker"]))
    assert ssh["calls"][-1][-1] == "pve-tags-set 101 merge apps;docker"

    # Supervised mode reads current tags and fails closed with CHANGE_REQUEST on tofu guests.
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    ssh["proc"] = FakeProc(b"docker;operational;tofu\n")
    with pytest.raises(PolicyError, match="tofu"):
        run(server.pve_tags_set("worker", 101, ["apps"], confirm=False))
    assert ssh["calls"][-1][-1] == "pve-tags-get 101"

    # Confirmed update skips pre-check and dispatches directly.
    run(server.pve_tags_set("worker", 101, ["apps", "docker"], mode="replace", confirm=True))
    assert ssh["calls"][-1][-1] == "pve-tags-set 101 replace apps;docker"


def test_list_hosts_exposes_allowed_stack_roots(ssh) -> None:
    by_name = {h["name"]: h for h in run(server.list_hosts())}
    assert by_name["worker"]["allowed_stack_roots"] == ["apps"]
    assert by_name["vault"]["allowed_stack_roots"] == []


def test_stack_bootstrap_git_and_compose(ssh, monkeypatch) -> None:
    timeouts = []
    orig_wait_for = asyncio.wait_for

    async def spy_wait_for(coro, *args, **kwargs):
        timeouts.append(kwargs.get("timeout"))
        return await orig_wait_for(coro, *args, **kwargs)

    monkeypatch.setattr(asyncio, "wait_for", spy_wait_for)

    run(server.stack_bootstrap("worker", "apps", "myapp", "git", repo_url="git@github.com:org/myapp.git"))
    assert ssh["calls"][-1][-1] == "stack-bootstrap apps myapp git git@github.com:org/myapp.git"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.DEVNULL
    assert timeouts[-1] == 180

    compose_yaml = "services:\n  web:\n    image: nginx:alpine\n"
    run(server.stack_bootstrap("worker", "apps", "myapp2", "compose", compose_yaml=compose_yaml))
    assert ssh["calls"][-1][-1] == "stack-bootstrap apps myapp2 compose"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.PIPE
    assert ssh["proc"].stdin_received == compose_yaml.encode("utf-8")
    assert timeouts[-1] == 180

    before = len(ssh["calls"])
    with pytest.raises(PolicyError, match="sensitive"):
        run(
            server.stack_bootstrap(
                "vault", "apps", "myapp2", "compose", compose_yaml=compose_yaml, confirm=True
            )
        )
    with pytest.raises(PolicyError, match="secrets"):
        run(server.stack_bootstrap("worker", "apps", "myapp2", "compose", compose_yaml="DB_PASSWORD=hunter2"))
    assert len(ssh["calls"]) == before


def test_stack_updates_offline_registry_and_policy(ssh, monkeypatch, tmp_path) -> None:
    timeouts = []
    orig_wait_for = asyncio.wait_for

    async def spy_wait_for(coro, *args, **kwargs):
        timeouts.append(kwargs.get("timeout"))
        return await orig_wait_for(coro, *args, **kwargs)

    monkeypatch.setattr(asyncio, "wait_for", spy_wait_for)

    run(server.stack_updates("worker"))
    assert ssh["calls"][-1][-1] == "stack-updates offline app"
    assert timeouts[-1] == 60

    run(server.stack_updates("worker", check_registry=True))
    assert ssh["calls"][-1][-1] == "stack-updates registry app"
    assert timeouts[-1] == 180

    # Read-only: allowed on sensitive hosts as well.
    run(server.stack_updates("vault"))
    assert ssh["calls"][-1][-1] == "stack-updates offline vw"

    # Empty allowed_stacks auto-discovers stacks on the remote host.
    cfg_empty = tmp_path / "hosts_empty.yaml"
    cfg_empty.write_text("hosts:\n  empty:\n    ssh_host: empty-ssh\n    tier: operational\n")
    monkeypatch.setattr(server, "_DEFAULT_CONFIG", cfg_empty)
    run(server.stack_updates("empty"))
    assert ssh["calls"][-1][-1] == "stack-updates offline"

    # Invalid stack identifier in allowed_stacks fails closed.
    before = len(ssh["calls"])
    cfg_bad = tmp_path / "hosts_bad.yaml"
    cfg_bad.write_text(
        "hosts:\n  bad:\n    ssh_host: bad-ssh\n    tier: operational\n    allowed_stacks: ['-bad']\n"
    )
    monkeypatch.setattr(server, "_DEFAULT_CONFIG", cfg_bad)
    with pytest.raises(PolicyError, match="Invalid stack"):
        run(server.stack_updates("bad"))
    assert len(ssh["calls"]) == before


def test_self_update(ssh) -> None:
    run(server.self_update("worker"))
    assert ssh["calls"][-1][-1] == "self-update"

    run(server.self_update("core"))
    assert ssh["calls"][-1][-1] == "self-update"

    with pytest.raises(PolicyError, match="sensitive"):
        run(server.self_update("vault", confirm=True))


def test_run_remote_accepts_bytes_stdin(ssh) -> None:
    cfg = server._get_host("worker")
    raw_bytes = b"\x00\x01\xffBUNDLE"
    assert run(server._run_remote(cfg, "stack-sync app main build", stdin_data=raw_bytes)) == "ok"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.PIPE
    assert ssh["proc"].stdin_received == raw_bytes


def test_create_local_git_bundle_real_and_guards(monkeypatch, tmp_path) -> None:
    import subprocess

    repo = tmp_path / "upstream"
    repo.mkdir()
    git_env = {
        "PATH": "/usr/bin:/bin",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, env=git_env, check=True)
    (repo / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:alpine\n")
    subprocess.run(["git", "add", "."], cwd=repo, env=git_env, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, env=git_env, check=True)

    bundle_bytes = run(server._create_local_git_bundle(f"file://{repo}", branch="main"))
    assert bundle_bytes.startswith(b"# v2 git bundle") or bundle_bytes.startswith(b"# v3 git bundle")

    with pytest.raises(PolicyError, match="Invalid branch"):
        run(server._create_local_git_bundle(f"file://{repo}", branch="-bad"))

    # Enforce _GIT_BUNDLE_MAX_BYTES fail-closed limit.
    monkeypatch.setattr(server, "_GIT_BUNDLE_MAX_BYTES", 10)
    with pytest.raises(PolicyError, match="10-byte limit"):
        run(server._create_local_git_bundle(f"file://{repo}", branch="main"))


def test_create_local_git_bundle_mocks_env_redaction_and_timeout(monkeypatch) -> None:
    captured_envs = []

    async def fake_exec(*cmd, **kwargs):
        captured_envs.append((list(cmd), kwargs.get("env")))
        return FakeProc(b"", b"fatal: https://user:secret123@github.com/org/app.git failed", rc=128)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    with pytest.raises(RuntimeError, match="Local git command failed") as ei:
        run(server._create_local_git_bundle("git@github.com:org/app.git", branch="main"))
    assert "secret123" not in str(ei.value)
    assert "https://[REDACTED]@github.com/org/app.git" in str(ei.value)
    cmd, env = captured_envs[0]
    assert cmd[:6] == ["git", "clone", "--bare", "--single-branch", "--branch", "main"]
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_SSH_COMMAND"] == "ssh -o BatchMode=yes"

    # Timeout kills local git subprocess.
    hang_proc = FakeProc(hang=True)
    monkeypatch.setattr(server, "_SSH_BUILD_TIMEOUT_S", 0.05)

    async def fake_hang(*cmd, **kwargs):
        return hang_proc

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_hang)
    with pytest.raises(RuntimeError, match="timed out"):
        run(server._create_local_git_bundle("git@github.com:org/app.git"))
    assert hang_proc.killed


def test_stack_bootstrap_bundle_and_stack_sync(ssh, monkeypatch) -> None:
    bundle_calls = []
    timeouts = []
    orig_wait_for = asyncio.wait_for

    async def spy_wait_for(coro, *args, **kwargs):
        timeouts.append(kwargs.get("timeout"))
        return await orig_wait_for(coro, *args, **kwargs)

    async def fake_bundle(repo_url: str, branch: str = "main") -> bytes:
        bundle_calls.append((repo_url, branch))
        return b"FAKE_BUNDLE_BYTES"

    monkeypatch.setattr(asyncio, "wait_for", spy_wait_for)
    monkeypatch.setattr(server, "_create_local_git_bundle", fake_bundle)

    # stack_bootstrap(source="bundle")
    run(
        server.stack_bootstrap(
            "worker",
            "apps",
            "myapp3",
            "bundle",
            repo_url="git@github.com:org/myapp3.git",
            branch="release",
        )
    )
    assert bundle_calls[-1] == ("git@github.com:org/myapp3.git", "release")
    assert ssh["calls"][-1][-1] == "stack-bootstrap apps myapp3 bundle git@github.com:org/myapp3.git"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.PIPE
    assert ssh["proc"].stdin_received == b"FAKE_BUNDLE_BYTES"
    assert timeouts[-1] == 180

    # stack_sync using host.stack_repos default (repo_url omitted)
    run(server.stack_sync("worker", "app"))
    assert bundle_calls[-1] == ("git@github.com:org/app.git", "main")
    assert ssh["calls"][-1][-1] == "stack-sync app main build"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.PIPE
    assert ssh["proc"].stdin_received == b"FAKE_BUNDLE_BYTES"
    assert timeouts[-1] == 180

    # stack_sync pull-only with custom branch and explicit repo_url
    run(
        server.stack_sync(
            "worker", "app", branch="staging", repo_url="git@github.com:org/other.git", build=False
        )
    )
    assert bundle_calls[-1] == ("git@github.com:org/other.git", "staging")
    assert ssh["calls"][-1][-1] == "stack-sync app staging pull-only"

    # Policy checks fail before building bundle or calling SSH.
    before_bundles = len(bundle_calls)
    before_ssh = len(ssh["calls"])
    run(server.stack_sync("core", "mon", confirm=False))
    assert ssh["calls"][-1][-1] == "stack-sync mon main build"
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.stack_sync("vault", "vw", confirm=True))
    with pytest.raises(PolicyError, match="Invalid branch"):
        run(server.stack_sync("worker", "app", branch="-bad"))
    assert len(bundle_calls) == before_bundles + 1
    assert len(ssh["calls"]) == before_ssh + 1


def test_stack_updates_resolves_no_auth_locally(ssh, monkeypatch, tmp_path) -> None:
    cfg = tmp_path / "hosts_multi.yaml"
    cfg.write_text(
        "hosts:\n"
        "  worker:\n"
        "    ssh_host: worker-ssh\n"
        "    tier: operational\n"
        "    allowed_stacks: [app, degraded_app, no_repo]\n"
        "    allowed_repo_prefixes: ['git@github.com:org/']\n"
        "    stack_repos:\n"
        "      app: git@github.com:org/app.git\n"
        "      degraded_app: git@github.com:org/degraded.git\n"
    )
    monkeypatch.setattr(server, "_DEFAULT_CONFIG", cfg)

    remote_tsv = (
        b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\n"
        b"app\t2/2\tno-auth(abc1234)\tin-sync\tgit-no-auth\n"
        b"degraded_app\t1/2\tno-auth(abc1234)\tin-sync\tdegraded\n"
        b"no_repo\t2/2\tno-auth(9999999)\tin-sync\tgit-no-auth\n"
    )

    # Case 1: app is behind, degraded_app is synced (stays degraded).
    ssh["proc"] = FakeProc(remote_tsv)

    async def fake_ls_remote(repo_url: str, ref: str = "HEAD") -> str | None:
        if repo_url == "git@github.com:org/app.git":
            return "def5678999999999999999999999999999999999"
        if repo_url == "git@github.com:org/degraded.git":
            return "abc1234999999999999999999999999999999999"
        return None

    monkeypatch.setattr(server, "_local_git_ls_remote", fake_ls_remote)
    out = run(server.stack_updates("worker"))
    rows = {line.split("\t")[0]: line.split("\t") for line in out.strip().splitlines()[1:]}
    assert rows["app"] == ["app", "2/2", "behind(abc1234->def5678)", "in-sync", "update-git"]
    assert rows["degraded_app"] == ["degraded_app", "1/2", "synced", "in-sync", "degraded"]
    assert rows["no_repo"] == ["no_repo", "2/2", "no-auth(9999999)", "in-sync", "git-no-auth"]

    # Case 2: app synced & local ls-remote failing degrades gracefully.
    ssh["proc"] = FakeProc(
        b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t2/2\tno-auth(abc1234)\tin-sync\tgit-no-auth\n"
    )

    async def fake_ls_remote_sync(repo_url: str, ref: str = "HEAD") -> str | None:
        return "abc1234999999999999999999999999999999999"

    monkeypatch.setattr(server, "_local_git_ls_remote", fake_ls_remote_sync)
    assert run(server.stack_updates("worker")).strip().splitlines()[1] == "app\t2/2\tsynced\tin-sync\tok"

    async def fake_ls_remote_fail(repo_url: str, ref: str = "HEAD") -> str | None:
        return None

    monkeypatch.setattr(server, "_local_git_ls_remote", fake_ls_remote_fail)
    row_fail = run(server.stack_updates("worker")).strip().splitlines()[1]
    assert row_fail == "app\t2/2\tno-auth(abc1234)\tin-sync\tgit-no-auth"


def test_list_hosts_exposes_operation_mode_and_observer_blocks_mutations(ssh, monkeypatch) -> None:
    monkeypatch.delenv("INFRA_AGENT_MODE", raising=False)
    assert all(h["operation_mode"] == "standard" for h in run(server.list_hosts()))

    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    assert all(h["operation_mode"] == "supervised" for h in run(server.list_hosts()))

    monkeypatch.setenv("INFRA_AGENT_MODE", "observer")
    assert all(h["operation_mode"] == "observer" for h in run(server.list_hosts()))
    assert run(server.host_vitals("worker")) == "ok"
    before_calls = len(ssh["calls"])
    with pytest.raises(PolicyError, match="observer"):
        run(server.stack_apply("worker", "app", "restart"))
    with pytest.raises(PolicyError, match="observer"):
        run(server.unit_restart("worker", "caddy"))
    with pytest.raises(PolicyError, match="observer"):
        run(server.docker_prune("worker"))
    assert len(ssh["calls"]) == before_calls


def test_stack_bootstrap_auto_registers_into_generated_hosts(ssh, monkeypatch, tmp_path) -> None:
    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(
        "hosts:\n"
        "  worker:\n"
        "    ssh_host: worker-ssh\n"
        "    tier: operational\n"
        "    allowed_stacks: [app]\n"
        "    allowed_stack_roots: [apps]\n"
        "    allowed_repo_prefixes: ['git@github.com:org/']\n"
    )
    monkeypatch.setattr(server, "_DEFAULT_CONFIG", cfg)

    async def fake_bundle(repo_url: str, branch: str = "main") -> bytes:
        return b"FAKE_BUNDLE"

    monkeypatch.setattr(server, "_create_local_git_bundle", fake_bundle)

    # Failed bootstrap must not register the stack.
    ssh["proc"] = FakeProc(b"", err=b"boom", rc=1)
    with pytest.raises(RuntimeError):
        run(
            server.stack_bootstrap(
                "worker", "apps", "newapp", "bundle", repo_url="git@github.com:org/newapp.git"
            )
        )
    assert not (tmp_path / "hosts.generated.yaml").exists()

    # Successful bootstrap registers stack + repo_url so stack_plan, stack_sync, stack_logs work.
    ssh["proc"] = FakeProc(b"bootstrapped\n")
    run(
        server.stack_bootstrap(
            "worker", "apps", "newapp", "bundle", repo_url="git@github.com:org/newapp.git"
        )
    )
    assert (tmp_path / "hosts.generated.yaml").exists()
    assert run(server.stack_plan("worker", "newapp")) == "bootstrapped\n"
    assert run(server.stack_logs("worker", "newapp")) == "bootstrapped\n"
    assert run(server.stack_sync("worker", "newapp")) == "bootstrapped\n"


def test_stack_env_set_blind_pipes_and_never_returns_secrets(ssh, tmp_path) -> None:
    env_file = tmp_path / "app.env"
    sample_val = "s3cr3t_t0k3n_do_not_echo"
    env_file.write_text(f"# prod secrets\nAPI_TOKEN={sample_val}\nDB_HOST=localhost\n")

    out = run(server.stack_env_set("worker", "app", str(env_file)))
    assert out == "API_TOKEN=[SET]\nDB_HOST=[SET]"
    assert sample_val not in out
    assert ssh["calls"][-1][-1] == "stack-env-set app"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.PIPE
    assert ssh["proc"].stdin_received == env_file.read_bytes()

    out_core = run(server.stack_env_set("core", "mon", str(env_file), confirm=False))
    assert out_core == "API_TOKEN=[SET]\nDB_HOST=[SET]"

    before = len(ssh["calls"])
    with pytest.raises(PolicyError, match="not found"):
        run(server.stack_env_set("worker", "app", str(tmp_path / "missing.env")))
    assert len(ssh["calls"]) == before


def test_stack_apply_pull_registry_auth_hint(ssh) -> None:
    ssh["proc"] = FakeProc(
        b"",
        err=b"Error response from daemon: error from registry: unauthorized\n",
        rc=1,
    )
    with pytest.raises(RuntimeError, match="Running containers were left untouched"):
        run(server.stack_apply("worker", "app", "pull-up"))

    with pytest.raises(RuntimeError, match="Registry authentication failed") as exc_info:
        run(server.stack_apply("worker", "app", "pull"))
    assert "Running containers were left untouched" not in str(exc_info.value)

    ssh["proc"] = FakeProc(b"", err=b"network timeout\n", rc=1)
    with pytest.raises(RuntimeError, match="network timeout") as plain_exc:
        run(server.stack_apply("worker", "app", "pull-up"))
    assert "Registry authentication failed" not in str(plain_exc.value)


def test_stack_apply_with_ephemeral_registry_auth(ssh, monkeypatch, tmp_path) -> None:
    import base64
    import json

    monkeypatch.delenv("INFRA_AGENT_REGISTRY_AUTH")
    docker_dir = tmp_path / "docker"
    docker_dir.mkdir()
    (docker_dir / "config.json").write_text(
        json.dumps({"auths": {"ghcr.io": {"auth": "dXNlcjpwYXQ="}}})
    )
    monkeypatch.setenv("DOCKER_CONFIG", str(docker_dir))

    run(server.stack_apply("worker", "app", "pull-up"))
    assert ssh["calls"][-1][-1] == "stack-apply app pull-up with-auth"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.PIPE
    assert json.loads(ssh["proc"].stdin_received.decode("utf-8")) == {
        "auths": {"ghcr.io": {"auth": "dXNlcjpwYXQ="}}
    }

    # `up` does not request or pipe registry auth.
    run(server.stack_apply("worker", "app", "up"))
    assert ssh["calls"][-1][-1] == "stack-apply app up"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.DEVNULL

    # Fallback to `gh auth token` when Docker config is missing.
    monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / "missing-docker"))

    async def fake_gh_token(cmd, *, stdin_text=None, extra_env=None):
        if cmd == ["gh", "auth", "token"]:
            return "ghp_test_token_123"
        return None

    monkeypatch.setattr(server, "_run_local_cred_cmd", fake_gh_token)
    run(server.stack_apply("worker", "app", "pull"))
    assert ssh["calls"][-1][-1] == "stack-apply app pull with-auth"
    expected_auth = base64.b64encode(b"x-access-token:ghp_test_token_123").decode("ascii")
    assert json.loads(ssh["proc"].stdin_received.decode("utf-8")) == {
        "auths": {"ghcr.io": {"auth": expected_auth}}
    }


def test_audit_logging_and_summary(ssh, monkeypatch, tmp_path):
    import json

    audit_file = tmp_path / "custom-audit.jsonl"
    monkeypatch.setenv("INFRA_AGENT_AUDIT_LOG", str(audit_file))

    run(server.host_vitals("worker"))
    with pytest.raises(PolicyError):
        run(server.stack_apply("vault", "vw", "up"))
    ssh["proc"] = RuntimeError("ssh down")
    with pytest.raises(RuntimeError):
        run(server.service_triage("worker"))

    lines = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    assert [(entry["tool"], entry["host"], entry["status"]) for entry in lines] == [
        ("host_vitals", "worker", "ok"),
        ("stack_apply", "vault", "denied"),
        ("service_triage", "worker", "error"),
    ]
    # Metadata-only: secrets or payloads are never recorded.
    assert set(lines[0].keys()) == {"ts", "tool", "host", "status", "duration_ms", "output_chars"}

    summary = run(server.audit_summary())
    assert "total=3\tok=1\tdenied=1\terror=1" in summary
    assert "host_vitals\t1\t1\t0\t0" in summary
    assert "stack_apply\t1\t0\t1\t0" in summary
    assert "service_triage\t1\t0\t0\t1" in summary

    monkeypatch.setenv("INFRA_AGENT_AUDIT_LOG", "off")
    assert "disabled" in run(server.audit_summary())


def test_fleet_triage_compacts_healthy_and_isolates_failures(ssh, monkeypatch, tmp_path) -> None:
    import json

    audit_file = tmp_path / "fleet-audit.jsonl"
    monkeypatch.setenv("INFRA_AGENT_AUDIT_LOG", str(audit_file))

    healthy_triage = (
        b"=== FAILED CONTAINERS (restarting/exited) ===\n\n"
        b"=== UNHEALTHY CONTAINERS ===\n\n"
        b"=== RUNNING CONTAINERS ===\nrunning: 14 containers (pass verbose=True to list)\n"
        b"=== FAILED SYSTEMD UNITS ===\nUNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n"
        b"=== FAILED TIMERS ===\nUNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n"
        b"=== RECENT OOM KILLS (24h) ===\n-- No entries --\n"
    )
    degraded_triage = (
        b"=== FAILED CONTAINERS (restarting/exited) ===\n"
        b"api\tRestarting (1) 2 minutes ago\trestarting\n"
        b"=== UNHEALTHY CONTAINERS ===\n\n"
        b"=== RUNNING CONTAINERS ===\nrunning: 5 containers (pass verbose=True to list)\n"
        b"=== FAILED SYSTEMD UNITS ===\nUNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n"
        b"=== FAILED TIMERS ===\nUNIT LOAD ACTIVE SUB DESCRIPTION\n\n0 loaded units listed.\n"
        b"=== RECENT OOM KILLS (24h) ===\n-- No entries --\n"
    )

    async def fake_exec(*cmd, **kwargs):
        ssh["calls"].append(list(cmd))
        ssh["stdin_modes"].append(kwargs.get("stdin"))
        target = cmd[-2]
        if target == "worker-ssh":
            return FakeProc(degraded_triage)
        if target == "core-ssh":
            return FakeProc(healthy_triage)
        return FakeProc(b"", b"ssh: connect to host vault-ssh: Connection timed out", rc=255)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    out = run(server.fleet_triage())
    lines = out.splitlines()
    assert lines[0] == (
        "HOST\tTIER\tFAILED_CT\tUNHEALTHY\tRUNNING\tFAILED_UNITS\tFAILED_TIMERS\tOOM_24H\tSTATUS"
    )
    assert "worker\toperational\t1\t0\t5\t0\t0\t0\tdegraded" in out
    assert "core\tcritical\t0\t0\t14\t0\t0\t0\tok" in out
    assert "vault\tsensitive\t-\t-\t-\t-\t-\t-\terror" in out
    assert "=== worker ===" in out
    assert "api\tRestarting (1) 2 minutes ago\trestarting" in out
    assert "=== core ===" not in out
    assert "0 loaded units listed" not in out
    assert "=== vault (error) ===" in out

    with pytest.raises(PolicyError, match="Unknown host 'ghost'"):
        run(server.fleet_triage(hosts=["worker", "ghost"]))

    events = [json.loads(line) for line in audit_file.read_text(encoding="utf-8").splitlines()]
    assert events[0]["tool"] == "fleet_triage"
    assert events[0]["host"] == "fleet"


def test_fleet_updates_merges_hosts_and_skips_empty_stacks(ssh, monkeypatch, tmp_path) -> None:
    cfg = tmp_path / "hosts-fleet.yaml"
    cfg.write_text(
        """
hosts:
  pve:
    ssh_host: pve-ssh
    tier: operational
  worker:
    ssh_host: worker-ssh
    tier: operational
    allowed_stacks: [app]
  core:
    ssh_host: core-ssh
    tier: critical
    allowed_stacks: [mon]
"""
    )
    monkeypatch.setattr(server, "_DEFAULT_CONFIG", cfg)

    async def fake_exec(*cmd, **kwargs):
        ssh["calls"].append(list(cmd))
        ssh["stdin_modes"].append(kwargs.get("stdin"))
        target = cmd[-2]
        if target == "pve-ssh":
            return FakeProc(b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\n")
        if target == "worker-ssh":
            return FakeProc(b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t2/2\tsynced\tin-sync\tok\n")
        if target == "core-ssh":
            return FakeProc(
                b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\nmon\t1/2\tbehind(aa->bb)\tin-sync\tdegraded\n"
            )
        raise AssertionError(f"Unexpected ssh target: {target}")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    out = run(server.fleet_updates())
    assert out == (
        "HOST\tSTACK\tRUNNING\tGIT\tIMAGE\tSTATUS\n"
        "pve\t-\t-\t-\t-\tempty\n"
        "worker\tapp\t2/2\tsynced\tin-sync\tok\n"
        "core\tmon\t1/2\tbehind(aa->bb)\tin-sync\tdegraded"
    )

    out_with_pve = run(server.fleet_updates(hosts=["pve", "worker"]))
    assert "pve\t-\t-\t-\t-\tempty" in out_with_pve
    assert "worker\tapp\t2/2\tsynced\tin-sync\tok" in out_with_pve


def test_logs_with_filters_and_validation(ssh) -> None:
    run(server.service_logs("worker", "web", lines=50, since="1h", errors_only=True, grep="502"))
    assert ssh["calls"][-1][-1] == "docker-logs web 50 since=1h errors=1 grep=502"

    run(server.service_logs("worker", "docker", source="journal", lines=20, since="15m"))
    assert ssh["calls"][-1][-1] == "journal docker 20 since=15m"

    run(server.stack_logs("worker", "app", lines=100, since="24h", errors_only=True))
    assert ssh["calls"][-1][-1] == "stack-logs app 100 since=24h errors=1"

    with pytest.raises(PolicyError, match="since"):
        run(server.service_logs("worker", "web", since="0h"))
    with pytest.raises(PolicyError, match="grep"):
        run(server.stack_logs("worker", "app", grep="--help"))


def test_snapshot_prerequisite_for_stack_apply_and_sync(ssh, monkeypatch, tmp_path) -> None:
    from datetime import datetime, timedelta
    from zoneinfo import ZoneInfo

    cfg = tmp_path / "hosts-snap.yaml"
    cfg.write_text(
        """
hosts:
  pve-node:
    ssh_host: pve-ssh
    tier: operational
    allowed_vmids: [101]
  worker:
    ssh_host: worker-ssh
    tier: operational
    pve_host: pve-node
    pve_vmid: 101
    snapshot_max_age_hours: 2
    allowed_stacks: [app]
    allowed_repo_prefixes:
      - https://github.com/org/
    stack_repos:
      app: https://github.com/org/app.git
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(server, "_DEFAULT_CONFIG", cfg)

    async def fake_bundle(repo_url: str, branch: str = "main") -> bytes:
        return b"bundle"

    monkeypatch.setattr(server, "_create_local_git_bundle", fake_bundle)

    tz = ZoneInfo("America/Sao_Paulo")
    now = datetime.now(tz)
    stale_ts = (now - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M:%S")
    fresh_ts = (now - timedelta(minutes=20)).strftime("%Y-%m-%d %H:%M:%S")

    snap_state = {
        "output": (
            f"`-> manual-snap    {fresh_ts}    manual\n"
            f" `-> agent-old     {stale_ts}    stale\n"
            " `-> current       no-more-keys    You are here!\n"
        ).encode()
    }

    async def fake_exec(*cmd, **kwargs):
        ssh["calls"].append(list(cmd))
        ssh["stdin_modes"].append(kwargs.get("stdin"))
        target = cmd[-2]
        remote_cmd = cmd[-1]
        if target == "pve-ssh" and remote_cmd == "pve-snapshot-list 101":
            return FakeProc(snap_state["output"])
        return FakeProc(b"ok\n")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    monkeypatch.setenv("INFRA_AGENT_REQUIRE_SNAPSHOT", "1")

    # Non-gated action succeeds without querying PVE snapshots.
    run(server.stack_apply("worker", "app", "up"))
    assert all(c[-1] != "pve-snapshot-list 101" for c in ssh["calls"])

    # Gated actions fail closed when only stale/non-agent snapshots exist.
    for action in ("deploy", "up-build", "pull-up"):
        with pytest.raises(PolicyError, match="recent 'agent-\\*' snapshot"):
            run(server.stack_apply("worker", "app", action))
    with pytest.raises(PolicyError, match="recent 'agent-\\*' snapshot"):
        run(server.stack_sync("worker", "app"))

    # Fresh agent-* snapshot unblocks all gated actions.
    snap_state["output"] = (
        f"`-> agent-pre-deploy    {fresh_ts}    ready\n"
        " `-> current            no-more-keys    You are here!\n"
    ).encode()
    ssh["calls"].clear()
    run(server.stack_apply("worker", "app", "deploy"))
    assert ssh["calls"][0][-2:] == ["pve-ssh", "pve-snapshot-list 101"]
    assert ssh["calls"][1][-2:] == ["worker-ssh", "stack-apply app deploy"]

    run(server.stack_apply("worker", "app", "up-build"))
    run(server.stack_apply("worker", "app", "pull-up"))
    run(server.stack_sync("worker", "app"))


def test_snapshot_prerequisite_for_pve_guest_action(ssh, monkeypatch, tmp_path) -> None:
    from datetime import datetime, timedelta
    from zoneinfo import ZoneInfo

    cfg = tmp_path / "hosts-pve-snap.yaml"
    cfg.write_text(
        """
hosts:
  pve-node:
    ssh_host: pve-ssh
    tier: operational
    allowed_vmids: [101]
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(server, "_DEFAULT_CONFIG", cfg)

    tz = ZoneInfo("America/Sao_Paulo")
    fresh_ts = (datetime.now(tz) - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
    snap_state = {"output": b" `-> current    no-more-keys    You are here!\n"}

    async def fake_exec(*cmd, **kwargs):
        ssh["calls"].append(list(cmd))
        ssh["stdin_modes"].append(kwargs.get("stdin"))
        if cmd[-1] == "pve-snapshot-list 101":
            return FakeProc(snap_state["output"])
        return FakeProc(b"ok\n")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    monkeypatch.setenv("INFRA_AGENT_REQUIRE_SNAPSHOT", "1")

    # start does not require a snapshot
    run(server.pve_guest_action("pve-node", 101, "start"))

    # stop / reboot fail closed without a recent agent-* snapshot
    for action in ("stop", "reboot"):
        with pytest.raises(PolicyError, match="recent 'agent-\\*' snapshot"):
            run(server.pve_guest_action("pve-node", 101, action, confirm=True))

    snap_state["output"] = f"`-> agent-pre-stop    {fresh_ts}    ok\n".encode()
    run(server.pve_guest_action("pve-node", 101, "stop", confirm=True))
    assert ssh["calls"][-2][-1] == "pve-snapshot-list 101"
    assert ssh["calls"][-1][-1] == "pve-guest 101 stop"

    run(server.pve_guest_action("pve-node", 101, "reboot", confirm=True))
    assert ssh["calls"][-1][-1] == "pve-guest 101 reboot"


def test_server_confirm_gate_emits_change_request_and_audits_denied(
    ssh, monkeypatch, tmp_path
) -> None:
    import json

    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("INFRA_AGENT_AUDIT_LOG", str(audit_path))
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")

    with pytest.raises(PolicyError) as exc_info:
        run(server.stack_apply("core", "mon", "restart", confirm=False))
    lines = [
        line for line in str(exc_info.value).splitlines() if line.startswith("CHANGE_REQUEST: ")
    ]
    assert len(lines) == 1
    payload = json.loads(lines[0].removeprefix("CHANGE_REQUEST: "))
    assert payload == {
        "type": "CHANGE_REQUEST",
        "tool": "stack_apply",
        "host": "core",
        "tier": "critical",
        "mode": "supervised",
        "target": "mon",
        "action": "restart",
        "reason": "critical_tier",
        "review_tool": "stack_plan",
        "confirm_param": "confirm=True",
    }

    events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert events[-1]["tool"] == "stack_apply"
    assert events[-1]["host"] == "core"
    assert events[-1]["status"] == "denied"


def test_stack_rollback_tool(ssh) -> None:
    out = asyncio.run(server.stack_rollback("worker", "app", confirm=False))
    assert out == "ok"
    assert ssh["calls"][-1][-1] == "stack-rollback app"

    with pytest.raises(PolicyError, match="sensitive"):
        asyncio.run(server.stack_rollback("vault", "app", confirm=True))


def test_stack_apply_verify_rejects_non_starting_actions(ssh) -> None:
    for action in ("down", "pull", "build"):
        with pytest.raises(PolicyError, match="verify=True"):
            run(server.stack_apply("worker", "app", action, confirm=True, verify=True))
    assert ssh["calls"] == []


def test_stack_apply_verify_passes_when_healthy(ssh, monkeypatch) -> None:
    calls: list[str] = []

    async def fake_exec(*cmd, **kwargs):
        remote_cmd = cmd[-1]
        calls.append(remote_cmd)
        if remote_cmd == "stack-updates offline app":
            return FakeProc(b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t2/2\tsynced\tin-sync\tok\n")
        if remote_cmd == "stack-plan app":
            return FakeProc(b"compose config: OK\napp-web-1   Up 5 seconds (healthy)\n")
        return FakeProc(b"deployed")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    out = run(server.stack_apply("worker", "app", "up-build", verify=True))
    assert "deployed" in out
    assert "[verify] OK: 2/2 containers running, status=ok" in out
    assert calls == ["stack-apply app up-build", "stack-updates offline app", "stack-plan app"]


def test_stack_apply_verify_auto_rollbacks_on_degraded_and_unhealthy(ssh, monkeypatch) -> None:
    calls: list[str] = []

    async def fake_exec_degraded(*cmd, **kwargs):
        remote_cmd = cmd[-1]
        calls.append(remote_cmd)
        if remote_cmd == "stack-updates offline app":
            return FakeProc(
                b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t1/2\tsynced\tin-sync\tdegraded\n"
            )
        if remote_cmd == "stack-rollback app":
            return FakeProc(b"rolled back to abc123")
        return FakeProc(b"deployed")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec_degraded)
    with pytest.raises(RuntimeError, match="AUTO-ROLLBACK: SUCCEEDED") as exc_info:
        run(server.stack_apply("worker", "app", "pull-up", verify=True))
    assert "1/2 containers running" in str(exc_info.value)
    assert "rolled back to abc123" in str(exc_info.value)
    assert calls == ["stack-apply app pull-up", "stack-updates offline app", "stack-rollback app"]

    calls.clear()

    async def fake_exec_unhealthy(*cmd, **kwargs):
        remote_cmd = cmd[-1]
        calls.append(remote_cmd)
        if remote_cmd == "stack-updates offline app":
            return FakeProc(b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t2/2\tsynced\tin-sync\tok\n")
        if remote_cmd == "stack-plan app":
            return FakeProc(b"compose config: OK\napp-web-1   Up 5 seconds (unhealthy)\n")
        if remote_cmd == "stack-rollback app":
            return FakeProc(b"rolled back")
        return FakeProc(b"deployed")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec_unhealthy)
    with pytest.raises(RuntimeError, match="AUTO-ROLLBACK: SUCCEEDED"):
        run(server.stack_apply("worker", "app", "up", verify=True))
    assert calls == [
        "stack-apply app up",
        "stack-updates offline app",
        "stack-plan app",
        "stack-rollback app",
    ]


def test_stack_apply_verify_surfaces_rollback_failure(ssh, monkeypatch) -> None:
    async def fake_exec(*cmd, **kwargs):
        remote_cmd = cmd[-1]
        if remote_cmd == "stack-updates offline app":
            return FakeProc(
                b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t0/1\tsynced\tin-sync\tdegraded\n"
            )
        if remote_cmd == "stack-rollback app":
            return FakeProc(b"", b"no .infra-agent-prev", rc=1)
        return FakeProc(b"deployed")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    with pytest.raises(RuntimeError, match="AUTO-ROLLBACK: FAILED") as exc_info:
        run(server.stack_apply("worker", "app", "restart", verify=True))
    assert "no .infra-agent-prev" in str(exc_info.value)


def test_stack_sync_verify_and_auto_rollback(ssh, monkeypatch) -> None:
    calls: list[str] = []

    async def fake_bundle(repo_url: str, branch: str = "main") -> bytes:
        return b"BUNDLE"

    async def fake_exec(*cmd, **kwargs):
        remote_cmd = cmd[-1]
        calls.append(remote_cmd)
        if remote_cmd == "stack-updates offline app":
            return FakeProc(
                b"STACK\tRUNNING\tGIT\tIMAGE\tSTATUS\napp\t0/0\tsynced\tin-sync\tdegraded\n"
            )
        if remote_cmd == "stack-rollback app":
            return FakeProc(b"restored prev")
        return FakeProc(b"synced")

    monkeypatch.setattr(server, "_create_local_git_bundle", fake_bundle)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    with pytest.raises(RuntimeError, match="AUTO-ROLLBACK: SUCCEEDED"):
        run(server.stack_sync("worker", "app", verify=True))
    assert calls == ["stack-sync app main build", "stack-updates offline app", "stack-rollback app"]


def test_mcp_resources_hosts_profiles_and_audit(ssh, monkeypatch, tmp_path) -> None:
    import json

    from mcp.server.fastmcp.exceptions import ResourceError

    # Static resources and resource templates are registered on FastMCP.
    static_uris = {str(r.uri) for r in run(server.mcp.list_resources())}
    assert {"infra://hosts", "infra://audit/summary"} <= static_uris
    template_uris = {t.uriTemplate for t in run(server.mcp.list_resource_templates())}
    assert "infra://profiles/{host}" in template_uris

    # 1. infra://hosts returns sanitized JSON without ssh_host.
    hosts_res = list(run(server.mcp.read_resource("infra://hosts")))
    assert hosts_res[0].mime_type == "application/json"
    hosts_payload = json.loads(hosts_res[0].content)
    assert hosts_payload["operation_mode"] == "standard"
    by_name = {h["name"]: h for h in hosts_payload["hosts"]}
    assert set(by_name) == {"worker", "core", "vault"}
    assert "ssh_host" not in by_name["worker"]
    assert by_name["worker"]["allowed_stacks"] == ["app"]

    # 2. infra://profiles/{host} reads, redacts, truncates, and blocks traversal.
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir()
    monkeypatch.setattr(server, "_PROFILES_DIR", profiles_dir)

    (profiles_dir / "worker.md").write_text(
        "# worker\nAPI_TOKEN=ghp_1234567890abcdef1234567890abcdef\nnotes=ok\n",
        encoding="utf-8",
    )
    prof_res = list(run(server.mcp.read_resource("infra://profiles/worker")))
    assert prof_res[0].mime_type == "text/markdown"
    assert "ghp_1234567890" not in prof_res[0].content
    assert "API_TOKEN=[REDACTED]" in prof_res[0].content
    assert "notes=ok" in prof_res[0].content

    # Missing profile returns a clear message.
    missing_res = list(run(server.mcp.read_resource("infra://profiles/core")))
    assert "Profile not found" in missing_res[0].content

    # Truncation applies when output exceeds INFRA_AGENT_MAX_OUTPUT_CHARS.
    monkeypatch.setenv("INFRA_AGENT_MAX_OUTPUT_CHARS", "15")
    trunc_res = list(run(server.mcp.read_resource("infra://profiles/worker")))
    assert "[output truncated:" in trunc_res[0].content
    monkeypatch.delenv("INFRA_AGENT_MAX_OUTPUT_CHARS")

    # Path traversal and symlink escapes fail closed.
    for bad_host in ("-bad", ".hidden", "a..b", "%2e%2e", "bad/sub"):
        with pytest.raises(PolicyError, match="Invalid host"):
            run(server.resource_profile(bad_host))
        with pytest.raises((ResourceError, ValueError)):
            run(server.mcp.read_resource(f"infra://profiles/{bad_host}"))

    outside = tmp_path / "secret.md"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    (profiles_dir / "escape.md").symlink_to(outside)
    with pytest.raises(PolicyError, match="escapes"):
        run(server.resource_profile("escape"))
    with pytest.raises((ResourceError, ValueError)):
        run(server.mcp.read_resource("infra://profiles/escape"))

    # 3. infra://audit/summary returns local audit summary.
    audit_file = tmp_path / "resource-audit.jsonl"
    monkeypatch.setenv("INFRA_AGENT_AUDIT_LOG", str(audit_file))
    run(server.host_vitals("worker"))
    audit_res = list(run(server.mcp.read_resource("infra://audit/summary")))
    assert audit_res[0].mime_type == "text/plain"
    assert "host_vitals\t1\t1\t0\t0" in audit_res[0].content


def test_mcp_prompts_triage_and_safe_stack_deploy() -> None:
    prompts = {p.name: p for p in run(server.mcp.list_prompts())}
    assert {"triage_fleet", "safe_stack_deploy"} <= set(prompts)

    # triage_fleet default and scoped hosts
    triage_all = run(server.mcp.get_prompt("triage_fleet"))
    triage_text = triage_all.messages[0].content.text
    assert "list_hosts" in triage_text
    assert "fleet_triage" in triage_text
    assert "stack_logs" in triage_text and "service_logs" in triage_text

    triage_scoped = run(server.mcp.get_prompt("triage_fleet", {"hosts": "worker, core"}))
    assert "['worker', 'core']" in triage_scoped.messages[0].content.text

    with pytest.raises(ValueError, match="Invalid host"):
        run(server.mcp.get_prompt("triage_fleet", {"hosts": "worker,../bad"}))

    # safe_stack_deploy workflow and validation
    deploy = run(server.mcp.get_prompt("safe_stack_deploy", {"host": "worker", "stack": "app"}))
    deploy_text = deploy.messages[0].content.text
    for expected in (
        "stack_plan",
        "stack_updates",
        "stack_sync",
        "stack_apply",
        "verify=True",
        "CHANGE_REQUEST",
        "stack_logs",
    ):
        assert expected in deploy_text

    with pytest.raises(ValueError, match="Invalid stack"):
        run(server.mcp.get_prompt("safe_stack_deploy", {"host": "worker", "stack": "-bad"}))

    deploy_scoped = run(
        server.mcp.get_prompt(
            "safe_stack_deploy",
            {"host": "worker", "stack": "app", "services": "api, worker, api"},
        )
    )
    scoped_text = deploy_scoped.messages[0].content.text
    assert "services=['api', 'worker']" in scoped_text

    with pytest.raises(ValueError, match="Invalid service"):
        run(
            server.mcp.get_prompt(
                "safe_stack_deploy", {"host": "worker", "stack": "app", "services": "-bad"}
            )
        )

    assert "services=" in server.INSTRUCTIONS
    assert "stack_apply" in server.INSTRUCTIONS and "stack_sync" in server.INSTRUCTIONS


def test_stack_tools_with_services(ssh, monkeypatch, tmp_path) -> None:
    ssh["proc"] = FakeProc(b"ok\n")
    run(server.stack_apply("worker", "app", "up-build", services=["api", "worker", "api"]))
    assert ssh["calls"][-1][-1] == "stack-apply app up-build service=api service=worker"

    with pytest.raises(server.PolicyError, match="action='down'"):
        run(server.stack_apply("worker", "app", "down", confirm=True, services=["api"]))

    with pytest.raises(server.PolicyError, match="Invalid service"):
        run(server.stack_apply("worker", "app", "restart", services=["-flag"]))

    # With registry auth + services, both tokens are emitted cleanly.
    monkeypatch.delenv("INFRA_AGENT_REGISTRY_AUTH", raising=False)

    async def fake_auth() -> str:
        return '{"auths":{"ghcr.io":{"auth":"dXNlcjpwYXNz"}}}'

    monkeypatch.setattr(server, "_resolve_workstation_registry_auth", fake_auth)
    run(server.stack_apply("worker", "app", "pull-up", services=["api"]))
    assert ssh["calls"][-1][-1] == "stack-apply app pull-up with-auth service=api"

    # stack_sync forwards service= tokens when build=True and rejects them when build=False.
    async def fake_bundle(repo_url: str, branch: str = "main") -> bytes:
        return b"BUNDLE"

    monkeypatch.setattr(server, "_create_local_git_bundle", fake_bundle)
    run(
        server.stack_sync(
            "worker",
            "app",
            branch="main",
            repo_url="git@github.com:org/app.git",
            build=True,
            services=["api", "worker"],
        )
    )
    assert ssh["calls"][-1][-1] == "stack-sync app main build service=api service=worker"

    with pytest.raises(server.PolicyError, match="build=False"):
        run(
            server.stack_sync(
                "worker",
                "app",
                branch="main",
                repo_url="git@github.com:org/app.git",
                build=False,
                services=["api"],
            )
        )

    # stack_deploy_app forwards services to stack-apply.
    env_file = tmp_path / "svc.env"
    env_file.write_text("PORT=8080\n", encoding="utf-8")
    run(
        server.stack_deploy_app(
            host="worker",
            stack="app",
            env_file=str(env_file),
            action="up-build",
            verify=False,
            services=["api", "worker"],
        )
    )
    assert ssh["calls"][-1][-1] == "stack-apply app up-build service=api service=worker"


def test_host_exec_tool(ssh) -> None:
    ssh["proc"] = FakeProc(b"API_KEY=secret123\nuptime ok\n")
    out = run(server.host_exec("worker", "uptime", timeout_s=15))
    assert ssh["calls"][-1][-1] == "host-exec 15"
    assert ssh["stdin_modes"][-1] == asyncio.subprocess.PIPE
    assert ssh["proc"].stdin_received == b"uptime"
    assert "API_KEY=[REDACTED]" in out
    assert "secret123" not in out

    with pytest.raises(PolicyError, match="sensitive"):
        run(server.host_exec("vault", "uptime", confirm=True))

    # stack + tail_lines ergonomics
    ssh["proc"] = FakeProc(b"line1\nline2\nline3\nline4\n")
    out_tail = run(server.host_exec("worker", "pwd", stack="app", tail_lines=2))
    assert ssh["calls"][-1][-1] == "host-exec 30 app"
    assert "2 earlier lines omitted" in out_tail
    assert out_tail.endswith("line3\nline4")


def test_triage_with_logs_and_stack_discover(ssh) -> None:
    raw_triage = (
        b"=== FAILED CONTAINERS (restarting/exited) ===\n"
        b"api\tExited (1)\texited\n"
        b"=== UNHEALTHY CONTAINERS ===\n"
        b"=== RUNNING CONTAINERS ===\n"
        b"running: 1 containers (pass verbose=True to list)\n"
        b"=== FAILED SYSTEMD UNITS ===\n"
        b"=== FAILED TIMERS ===\n"
        b"=== RECENT OOM KILLS (24h) ===\n"
        b"=== DEGRADED LOGS ===\n"
        b"--- container: api ---\n"
        b"ERROR boom\n"
    )
    ssh["proc"] = FakeProc(raw_triage)
    out = run(server.service_triage("worker", with_logs=True))
    assert ssh["calls"][-1][-1] == "triage with-logs"
    assert "ERROR boom" in out

    ssh["proc"] = FakeProc(raw_triage)
    fleet_out = run(server.fleet_triage(hosts=["worker"], with_logs=True))
    assert ssh["calls"][-1][-1] == "triage with-logs"
    assert "[degraded_logs]" in fleet_out
    assert "ERROR boom" in fleet_out

    ssh["proc"] = FakeProc(b"STACK\tSTATUS\tDIR\tSOURCE\napp\tconfigured\t/srv/app\tstacks.conf\n")
    disc_out = run(server.stack_discover("worker"))
    assert ssh["calls"][-1][-1] == "stack-discover"
    assert "app\tconfigured" in disc_out


def test_stack_deploy_app_and_host_register(ssh, tmp_path) -> None:
    env_file = tmp_path / "app.env"
    env_file.write_text("PORT=8080\nSECRET=topsecret\n", encoding="utf-8")

    ssh["proc"] = FakeProc(b"ok\n")
    out = run(
        server.stack_deploy_app(
            host="worker",
            stack="app",
            env_file=str(env_file),
            action="up-build",
            verify=False,
        )
    )
    cmds = [call[-1] for call in ssh["calls"]]
    assert cmds == ["stack-env-set app", "stack-apply app up-build"]
    assert "[env]" in out
    assert "SECRET=[SET]" in out
    assert "topsecret" not in out
    assert "[apply]" in out

    reg_out = run(
        server.host_register(
            name="vm-test",
            ssh_host="ubuntu@10.0.0.88",
            tier="operational",
        )
    )
    assert "Registered host 'vm-test'" in reg_out
    assert "vm-test" in server.load_hosts(server._DEFAULT_CONFIG)


def test_registry_auth_prefers_openbao_over_docker_and_gh(ssh, monkeypatch, tmp_path) -> None:
    import base64
    import json

    monkeypatch.delenv("INFRA_AGENT_REGISTRY_AUTH")
    docker_dir = tmp_path / "docker"
    docker_dir.mkdir()
    (docker_dir / "config.json").write_text(
        json.dumps(
            {
                "auths": {
                    "ghcr.io": {"auth": "bG9jYWw6cGF0"},
                    "registry.example.internal": {"auth": "b3RoZXI6cGF0"},
                }
            }
        )
    )
    monkeypatch.setenv("DOCKER_CONFIG", str(docker_dir))

    async def fake_bao_github(**kwargs):
        return ("bao-ro-user", "ghp_bao_secret_token_999")

    monkeypatch.setattr(server.ssh, "read_github_ro_credentials", fake_bao_github)
    run(server.stack_apply("worker", "app", "pull-up"))
    assert ssh["calls"][-1][-1] == "stack-apply app pull-up with-auth"
    payload = json.loads(ssh["proc"].stdin_received.decode("utf-8"))
    expected_ghcr = base64.b64encode(b"bao-ro-user:ghp_bao_secret_token_999").decode("ascii")
    assert payload["auths"]["ghcr.io"] == {"auth": expected_ghcr}
    assert payload["auths"]["registry.example.internal"] == {"auth": "b3RoZXI6cGF0"}


def test_run_local_git_injects_openbao_header_only_for_github_https(monkeypatch) -> None:
    import base64

    captured: list[tuple[list[str], dict[str, str]]] = []
    sample_val = "ghp_openbao_git_ro_secret_12345"

    async def fake_bao_github(**kwargs):
        return ("x-access-token", sample_val)

    async def fake_exec(*cmd, **kwargs):
        captured.append((list(cmd), kwargs.get("env") or {}))
        return FakeProc(b"abc123\tHEAD\n", b"", rc=0)

    monkeypatch.setattr(server.ssh, "read_github_ro_credentials", fake_bao_github)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    # GitHub HTTPS URL gets GIT_CONFIG_* extraheader in child env only.
    run(server._run_local_git("ls-remote", "--", "https://github.com/org/repo.git", "HEAD"))
    cmd, env = captured[-1]
    assert sample_val not in " ".join(cmd)
    assert env["GIT_CONFIG_COUNT"] == "1"
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraheader"
    expected_b64 = base64.b64encode(f"x-access-token:{sample_val}".encode()).decode("ascii")
    assert env["GIT_CONFIG_VALUE_0"] == f"AUTHORIZATION: basic {expected_b64}"

    # Non-GitHub URL skips header injection.
    run(server._run_local_git("ls-remote", "--", "git@github.com:org/repo.git", "HEAD"))
    _, ssh_env = captured[-1]
    assert "GIT_CONFIG_KEY_0" not in ssh_env

    # Error output scrubs injected token even if git somehow echoes it.
    async def fake_fail(*cmd, **kwargs):
        return FakeProc(b"", f"fatal: rejected {sample_val}".encode(), rc=128)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_fail)
    with pytest.raises(RuntimeError, match="REDACTED_TOKEN") as ei:
        run(server._run_local_git("ls-remote", "--", "https://github.com/org/repo.git", "HEAD"))
    assert sample_val not in str(ei.value)


def test_run_local_git_openbao_403_names_credential_source(monkeypatch, tmp_path) -> None:
    sample_val = "ghp_openbao_git_ro_403_secret_98765"
    clone_dest = str(tmp_path / "repo.git")

    async def fake_bao_github(**kwargs):
        return ("x-access-token", sample_val)

    async def fake_403(*cmd, **kwargs):
        stderr = (
            "remote: Write access to repository not granted.\n"
            "fatal: unable to access 'https://github.com/org/repo.git/': "
            "The requested URL returned error: 403\n"
        )
        return FakeProc(b"", stderr.encode(), rc=128)

    monkeypatch.setattr(server.ssh, "read_github_ro_credentials", fake_bao_github)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_403)
    with pytest.raises(RuntimeError) as ei:
        run(server._run_local_git("clone", "--bare", "--", "https://github.com/org/repo.git", clone_dest))
    msg = str(ei.value)
    assert "OpenBao 'secret/infra/github/ro'" in msg
    assert "not used as fallback" in msg
    assert sample_val not in msg

    # Non-auth error does not emit the OpenBao auth hint.
    async def fake_non_auth(*cmd, **kwargs):
        return FakeProc(b"", b"fatal: Remote branch missing not found in upstream origin\n", rc=128)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_non_auth)
    with pytest.raises(RuntimeError) as ei_non_auth:
        run(server._run_local_git("clone", "--bare", "--", "https://github.com/org/repo.git", clone_dest))
    assert "secret/infra/github/ro" not in str(ei_non_auth.value)

    # Without OpenBao credentials, 403 does not blame OpenBao.
    async def fake_no_bao(**kwargs):
        return None

    monkeypatch.setattr(server.ssh, "read_github_ro_credentials", fake_no_bao)
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_403)
    with pytest.raises(RuntimeError) as ei_local:
        run(server._run_local_git("clone", "--bare", "--", "https://github.com/org/repo.git", clone_dest))
    assert "secret/infra/github/ro" not in str(ei_local.value)


def test_stack_env_set_from_openbao_blind_pipes_and_guards(ssh, monkeypatch, tmp_path) -> None:
    sample_val = "bao_prod_secret_do_not_expose_987"
    fetched_paths: list[str] = []

    class FakeBaoClient:
        async def read_kv_v2(self, path: str) -> dict[str, object]:
            fetched_paths.append(path)
            return {"WHATSAPP_TOKEN": sample_val, "PORT": 3000}

    monkeypatch.setattr(server.openbao, "get_default_client", lambda required=False: FakeBaoClient())

    out = run(server.stack_env_set("worker", "app", bao_path="secret/apps/prod/whatsapp-api"))
    assert out == "WHATSAPP_TOKEN=[SET]\nPORT=[SET]"
    assert sample_val not in out
    assert fetched_paths == ["secret/apps/prod/whatsapp-api"]
    assert ssh["calls"][-1][-1] == "stack-env-set app"
    assert ssh["proc"].stdin_received == f"WHATSAPP_TOKEN={sample_val}\nPORT=3000\n".encode()

    # Early fail-closed on sensitive host before touching OpenBao.
    fetched_paths.clear()
    with pytest.raises(PolicyError, match="sensitive"):
        run(server.stack_env_set("vault", "vw", bao_path="secret/apps/prod/vw"))
    assert fetched_paths == []

    # Mutually exclusive env_file vs bao_path.
    env_file = tmp_path / "x.env"
    env_file.write_text("A=1\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="exactly one"):
        run(server.stack_env_set("worker", "app"))
    with pytest.raises(PolicyError, match="exactly one"):
        run(server.stack_env_set("worker", "app", env_file=str(env_file), bao_path="secret/apps/a"))

    # Invalid OpenBao path raises PolicyError before calling OpenBao.
    with pytest.raises(PolicyError, match="Invalid OpenBao path"):
        run(server.stack_env_set("worker", "app", bao_path="secret/../sys/health"))
    assert fetched_paths == []

    # Missing OpenBao configuration fails closed.
    monkeypatch.setattr(
        server.openbao,
        "get_default_client",
        lambda required=False: (_ for _ in ()).throw(
            server.openbao.OpenBaoError("OpenBao is not configured")
        ),
    )
    with pytest.raises(server.openbao.OpenBaoError, match="not configured"):
        run(server.stack_env_set("worker", "app", bao_path="secret/apps/prod/whatsapp-api"))


def test_stack_deploy_app_with_openbao_bao_path(ssh, monkeypatch, tmp_path) -> None:
    sample_val = "deploy_bao_secret_456"

    class FakeBaoClient:
        async def read_kv_v2(self, path: str) -> dict[str, object]:
            assert path == "secret/apps/prod/app"
            return {"API_SECRET": sample_val}

    monkeypatch.setattr(server.openbao, "get_default_client", lambda required=False: FakeBaoClient())
    ssh["proc"] = FakeProc(b"ok\n")

    out = run(
        server.stack_deploy_app(
            host="worker",
            stack="app",
            bao_path="secret/apps/prod/app",
            action="pull-up",
            verify=False,
        )
    )
    assert [c[-1] for c in ssh["calls"]] == ["stack-env-set app", "stack-apply app pull-up"]
    assert "API_SECRET=[SET]" in out
    assert sample_val not in out

    env_file = tmp_path / "x.env"
    env_file.write_text("A=1\n", encoding="utf-8")
    with pytest.raises(PolicyError, match="at most one"):
        run(
            server.stack_deploy_app(
                host="worker",
                stack="app",
                env_file=str(env_file),
                bao_path="secret/apps/prod/app",
            )
        )


def test_stack_async_job_tools_and_guards(ssh, monkeypatch) -> None:
    ssh["proc"] = FakeProc(b"JOB_ID=job-20261220T180000Z-abc123\nSTATUS=running\n")

    out = run(
        server.stack_apply(
            "worker", "app", "up-build", services=["api"], async_job=True
        )
    )
    assert "JOB_ID=job-20261220T180000Z-abc123" in out
    assert ssh["calls"][-1][-1] == "stack-apply app up-build async service=api"

    with pytest.raises(PolicyError, match="cannot be combined with async_job"):
        run(server.stack_apply("worker", "app", "up-build", verify=True, async_job=True))

    with pytest.raises(PolicyError, match="only supported for build actions"):
        run(server.stack_apply("worker", "app", "pull-up", async_job=True))

    # stack_sync async
    async def fake_bundle(repo_url: str, branch: str = "main") -> bytes:
        return b"BUNDLE"

    monkeypatch.setattr(server, "_create_local_git_bundle", fake_bundle)

    out_sync = run(
        server.stack_sync("worker", "app", services=["api"], async_job=True)
    )
    assert "STATUS=running" in out_sync
    assert ssh["calls"][-1][-1] == "stack-sync app main build async service=api"

    with pytest.raises(PolicyError, match="cannot be combined with async_job"):
        run(server.stack_sync("worker", "app", verify=True, async_job=True))

    # stack_job_status clamps lines, rejects bad job_id, and preserves tail on truncation.
    ssh["proc"] = FakeProc(b"JOB_ID=job-20261220T180000Z-abc123\nSTATUS=succeeded\n")
    st_out = run(server.stack_job_status("worker", "job-20261220T180000Z-abc123", lines=999))
    assert "STATUS=succeeded" in st_out
    assert ssh["calls"][-1][-1] == "stack-job-status job-20261220T180000Z-abc123 500"

    with pytest.raises(PolicyError, match="Invalid job_id"):
        run(server.stack_job_status("worker", "../bad", lines=50))

    monkeypatch.setenv("INFRA_AGENT_MAX_OUTPUT_CHARS", "12")
    ssh["proc"] = FakeProc(b"0123456789ABCDEF")
    trunc_out = run(server.stack_job_status("worker", "job-20261220T180000Z-abc123", lines=10))
    assert trunc_out.endswith("456789ABCDEF")
