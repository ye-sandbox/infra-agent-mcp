import pytest

from infra_agent_mcp.policy import (
    _GIT_BUNDLE_MAX_BYTES,
    _MAX_COMPOSE_SERVICES,
    HostConfig,
    PolicyError,
    check_docker_prune,
    check_journal_vacuum,
    check_os_security_upgrade,
    check_pve_guest_action,
    check_pve_notes_set,
    check_pve_snapshot_action,
    check_pve_snapshot_gc,
    check_pve_tags_set,
    check_self_update,
    check_stack_apply,
    check_stack_bootstrap,
    check_stack_rollback,
    check_stack_sync,
    check_unit_restart,
    load_hosts,
    parse_pve_tags_output,
    redact_secrets,
    validate_identifier,
    validate_pve_tags,
    validate_services,
    validate_snapshot_name,
    validate_vacuum_size,
    validate_vacuum_time,
)


def test_validate_identifier_rejects_shell_injection() -> None:
    assert validate_identifier("whatsapp-api") == "whatsapp-api"
    for bad in ("foo;rm -rf /", "../etc", "a && b", "$(whoami)", "a/b", "-rf", "--follow", "a..b", ".hidden"):
        with pytest.raises(PolicyError):
            validate_identifier(bad)


def test_sensitive_host_blocks_all_stack_mutations() -> None:
    host = HostConfig(name="vault", ssh_host="vps-02", tier="sensitive", allowed_stacks=("vw",))
    with pytest.raises(PolicyError, match="sensitive"):
        check_stack_apply(host, "vw", "restart", confirm=True)


def test_critical_host_allows_direct_in_facilitator_and_requires_confirm_in_supervised(monkeypatch) -> None:
    host = HostConfig(name="core", ssh_host="core-infra", tier="critical", allowed_stacks=("grafana",))
    check_stack_apply(host, "grafana", "restart", confirm=False)
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    with pytest.raises(PolicyError, match="confirm=True"):
        check_stack_apply(host, "grafana", "restart", confirm=False)
    check_stack_apply(host, "grafana", "restart", confirm=True)


def test_operational_host_allows_whitelisted_stack() -> None:
    host = HostConfig(name="worker", ssh_host="apps-worker", tier="operational", allowed_stacks=("app1",))
    check_stack_apply(host, "app1", "up", confirm=False)
    with pytest.raises(PolicyError, match="allowed_stacks"):
        check_stack_apply(host, "traefik", "up", confirm=True)


def test_redact_secrets_masks_sensitive_lines() -> None:
    raw = "PORT=8080\nDB_PASSWORD=supersecret\nAPI_KEY: xyz123\nSTATUS=healthy"
    redacted = redact_secrets(raw)
    assert "supersecret" not in redacted
    assert "xyz123" not in redacted
    assert "PORT=8080" in redacted
    assert "STATUS=healthy" in redacted


def test_redact_preserves_key_names() -> None:
    out = redact_secrets("DB_PASSWORD=supersecret\nAPI_KEY: xyz123")
    assert "DB_PASSWORD=[REDACTED]" in out
    assert "API_KEY: [REDACTED]" in out
    assert "supersecret" not in out and "xyz123" not in out


def test_redact_urls_tokens_and_private_keys() -> None:
    raw = (
        "conn postgres://admin:hunter2@db:5432/app\n"
        "gh ghp_" + "a" * 36 + "\n"
        "aws AKIAABCDEFGHIJKLMNOP\n"
        "jwt eyJhbGciOi.eyJzdWIiOi.sig_nature\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc\n-----END RSA PRIVATE KEY-----\nafter"
    )
    out = redact_secrets(raw)
    for leaked in ("hunter2", "ghp_", "AKIAABCDEFGHIJKLMNOP", "eyJhbGciOi", "MIIEabc"):
        assert leaked not in out
    assert "postgres://[REDACTED]@db:5432/app" in out
    assert out.endswith("after")


def test_load_hosts_new_fields(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text(
        "hosts:\n  a:\n    ssh_host: a\n    tier: critical\n"
        "    restart_units: [docker]\n    allowed_containers: [web]\n"
    )
    h = load_hosts(f)["a"]
    assert h.restart_units == ("docker",) and h.allowed_containers == ("web",)


def test_load_hosts_rejects_restart_units_on_sensitive(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text("hosts:\n  a:\n    ssh_host: a\n    restart_units: [docker]\n")
    with pytest.raises(PolicyError, match="restart_units"):
        load_hosts(f)


def test_example_inventory_loads() -> None:
    from pathlib import Path

    hosts = load_hosts(Path(__file__).resolve().parents[1] / "hosts.example.yaml")
    assert hosts["backup-node"].tier == "sensitive" and hosts["backup-node"].restart_units == ()


def test_load_hosts_role_and_tags(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text(
        "hosts:\n  a:\n    ssh_host: a\n    role: proxmox\n    tags: [lxc, edge]\n"
        "  b:\n    ssh_host: b\n"
    )
    hosts = load_hosts(f)
    assert hosts["a"].role == "proxmox" and hosts["a"].tags == ("lxc", "edge")
    assert hosts["b"].role == "" and hosts["b"].tags == ()


def test_load_hosts_valid_and_defaults(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text("hosts:\n  a:\n    ssh_host: box\n")
    h = load_hosts(f)["a"]
    assert h.tier == "sensitive" and h.allowed_stacks == () and h.ssh_host == "box"


def test_load_hosts_missing_file(tmp_path) -> None:
    with pytest.raises(FileNotFoundError):
        load_hosts(tmp_path / "nope.yaml")


def test_load_hosts_invalid_tier(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text("hosts:\n  a:\n    ssh_host: box\n    tier: god\n")
    with pytest.raises(PolicyError, match="Invalid tier"):
        load_hosts(f)


def test_load_hosts_missing_ssh_host(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text("hosts:\n  a:\n    tier: operational\n")
    with pytest.raises(KeyError):
        load_hosts(f)


def test_load_hosts_empty_file(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text("")
    assert load_hosts(f) == {}


def test_unit_restart_policy(monkeypatch) -> None:
    def mk(tier):
        return HostConfig(name="h", ssh_host="h", tier=tier, restart_units=("docker",))

    check_unit_restart(mk("operational"), "docker", confirm=False)
    check_unit_restart(mk("critical"), "docker", confirm=False)
    with pytest.raises(PolicyError, match="sensitive"):
        check_unit_restart(mk("sensitive"), "docker", confirm=True)
    with pytest.raises(PolicyError, match="restart_units"):
        check_unit_restart(mk("operational"), "ssh", confirm=True)
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    with pytest.raises(PolicyError, match="confirm=True"):
        check_unit_restart(mk("critical"), "docker", confirm=False)


def test_pve_guest_action_policy(monkeypatch) -> None:
    def mk(tier):
        return HostConfig(name="h", ssh_host="h", tier=tier, allowed_vmids=(101,))

    for action in ("start", "stop", "reboot"):
        check_pve_guest_action(mk("operational"), 101, action, confirm=False)
        check_pve_guest_action(mk("critical"), 101, action, confirm=False)
    with pytest.raises(PolicyError, match="sensitive"):
        check_pve_guest_action(mk("sensitive"), 101, "start", confirm=True)
    with pytest.raises(PolicyError, match="allowed_vmids"):
        check_pve_guest_action(mk("operational"), 999, "start", confirm=True)
    with pytest.raises(PolicyError, match="Invalid vmid"):
        check_pve_guest_action(mk("operational"), 5, "start", confirm=True)
    with pytest.raises(PolicyError, match="Unsupported"):
        check_pve_guest_action(mk("operational"), 101, "destroy", confirm=True)
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    with pytest.raises(PolicyError, match="confirm"):
        check_pve_guest_action(mk("operational"), 101, "stop", confirm=False)


def test_load_hosts_allowed_vmids(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text("hosts:\n  a:\n    ssh_host: a\n    tier: operational\n    allowed_vmids: [101, 200]\n")
    assert load_hosts(f)["a"].allowed_vmids == (101, 200)
    for body, match in (
        ("tier: sensitive\n    allowed_vmids: [101]", "allowed_vmids"),
        ("tier: operational\n    allowed_vmids: [\"101\"]", "invalid allowed_vmids"),
        ("tier: operational\n    allowed_vmids: [5]", "invalid allowed_vmids"),
        ("tier: operational\n    allowed_vmids: 101", "must be a list"),
    ):
        f.write_text(f"hosts:\n  a:\n    ssh_host: a\n    {body}\n")
        with pytest.raises(PolicyError, match=match):
            load_hosts(f)


def test_pull_up_follows_stack_apply_policy(monkeypatch) -> None:
    op = HostConfig(name="w", ssh_host="w", tier="operational", allowed_stacks=("app",))
    check_stack_apply(op, "app", "pull-up", confirm=False)
    crit = HostConfig(name="c", ssh_host="c", tier="critical", allowed_stacks=("app",))
    check_stack_apply(crit, "app", "pull-up", confirm=False)
    sens = HostConfig(name="v", ssh_host="v", tier="sensitive", allowed_stacks=("app",))
    with pytest.raises(PolicyError, match="sensitive"):
        check_stack_apply(sens, "app", "pull-up", confirm=True)
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    with pytest.raises(PolicyError, match="confirm=True"):
        check_stack_apply(crit, "app", "pull-up", confirm=False)


def test_stack_apply_build_up_build_deploy_and_down_policy() -> None:
    op = HostConfig(name="w", ssh_host="w", tier="operational", allowed_stacks=("app",))
    crit = HostConfig(name="c", ssh_host="c", tier="critical", allowed_stacks=("app",))
    sens = HostConfig(name="v", ssh_host="v", tier="sensitive", allowed_stacks=("app",))

    for action in ("build", "up-build", "deploy", "down"):
        check_stack_apply(op, "app", action, confirm=False)
        check_stack_apply(crit, "app", action, confirm=False)
        with pytest.raises(PolicyError, match="sensitive"):
            check_stack_apply(sens, "app", action, confirm=True)

    with pytest.raises(PolicyError, match="allowed_stacks"):
        check_stack_apply(op, "other", "deploy", confirm=True)
    with pytest.raises(PolicyError, match="Unsupported"):
        check_stack_apply(op, "app", "nuke", confirm=True)


def test_validate_services_and_stack_scoping_policy() -> None:
    op = HostConfig(
        name="w",
        ssh_host="w",
        tier="operational",
        allowed_stacks=("app",),
        stack_repos={"app": "https://github.com/org/app.git"},
    )

    assert validate_services(None) == ()
    assert validate_services([]) == ()
    assert validate_services(["api", "worker", "api"]) == ("api", "worker")

    # Reject string instead of list so callers cannot accidentally iterate characters.
    with pytest.raises(PolicyError, match="must be a list"):
        validate_services("api")  # type: ignore[arg-type]

    for bad in (["-build"], ["../etc"], ["api;id"], [123]):
        with pytest.raises(PolicyError):
            validate_services(bad)  # type: ignore[arg-type]

    too_many = [f"svc{i}" for i in range(_MAX_COMPOSE_SERVICES + 1)]
    with pytest.raises(PolicyError, match="Too many services"):
        validate_services(too_many)

    assert check_stack_apply(op, "app", "up-build", confirm=False, services=["api", "worker"]) == (
        "api",
        "worker",
    )
    with pytest.raises(PolicyError, match="action='down'"):
        check_stack_apply(op, "app", "down", confirm=True, services=["api"])

    assert (
        check_stack_sync(op, "app", build=True, services=["api", "worker"])
        == "https://github.com/org/app.git"
    )
    with pytest.raises(PolicyError, match="build=False"):
        check_stack_sync(op, "app", build=False, services=["api"])


def test_stack_rollback_policy() -> None:
    op = HostConfig(name="worker", ssh_host="w", tier="operational", allowed_stacks=("app",))
    crit = HostConfig(name="core", ssh_host="c", tier="critical", allowed_stacks=("app",))
    sens = HostConfig(name="vault", ssh_host="v", tier="sensitive", allowed_stacks=("app",))

    check_stack_rollback(op, "app", confirm=False)
    check_stack_rollback(crit, "app", confirm=False)

    with pytest.raises(PolicyError, match="sensitive"):
        check_stack_rollback(sens, "app", confirm=True)

    with pytest.raises(PolicyError, match="allowed_stacks"):
        check_stack_rollback(op, "other", confirm=True)

    with pytest.raises(PolicyError, match="Invalid stack"):
        check_stack_rollback(op, "-bad", confirm=True)


def test_docker_prune_tiers() -> None:
    check_docker_prune(HostConfig(name="w", ssh_host="w", tier="operational"), confirm=False)
    crit = HostConfig(name="c", ssh_host="c", tier="critical")
    check_docker_prune(crit, confirm=False)
    with pytest.raises(PolicyError, match="sensitive"):
        check_docker_prune(HostConfig(name="v", ssh_host="v", tier="sensitive"), confirm=True)


def test_journal_vacuum_validation_and_tiers() -> None:
    for ok in ("1h", "24h", "8760h", "1d", "7d", "365d", "1w", "52w"):
        assert validate_vacuum_time(ok) == ok
    for bad in ("0h", "1s", "15m", "8761h", "366d", "53w", "-7d", "7d;rm", "1y"):
        with pytest.raises(PolicyError, match="Invalid vacuum_time"):
            validate_vacuum_time(bad)

    for ok in ("10M", "500M", "102400M", "1G", "100G"):
        assert validate_vacuum_size(ok) == ok
    for bad in ("0M", "9M", "102401M", "0G", "101G", "100K", "1T", "-1G"):
        with pytest.raises(PolicyError, match="Invalid vacuum_size"):
            validate_vacuum_size(bad)

    op = HostConfig(name="w", ssh_host="w", tier="operational")
    assert check_journal_vacuum(op, "7d", "", confirm=False) == ("7d", "")
    assert check_journal_vacuum(op, "", "500M", confirm=False) == ("", "500M")
    assert check_journal_vacuum(op, "14d", "1G", confirm=False) == ("14d", "1G")
    with pytest.raises(PolicyError, match="requires at least one"):
        check_journal_vacuum(op, "", "", confirm=False)

    crit = HostConfig(name="c", ssh_host="c", tier="critical")
    check_journal_vacuum(crit, "7d", "", confirm=False)

    sens = HostConfig(name="v", ssh_host="v", tier="sensitive")
    with pytest.raises(PolicyError, match="sensitive"):
        check_journal_vacuum(sens, "7d", "", confirm=True)


def test_os_security_upgrade_tiers(monkeypatch) -> None:
    op = HostConfig(name="w", ssh_host="w", tier="operational")
    check_os_security_upgrade(op, confirm=False)

    crit = HostConfig(name="c", ssh_host="c", tier="critical")
    check_os_security_upgrade(crit, confirm=False)

    sens = HostConfig(name="v", ssh_host="v", tier="sensitive")
    with pytest.raises(PolicyError, match="sensitive"):
        check_os_security_upgrade(sens, confirm=True)

    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    with pytest.raises(PolicyError, match="confirm=True"):
        check_os_security_upgrade(op, confirm=False)
    check_os_security_upgrade(op, confirm=True)

    monkeypatch.setenv("INFRA_AGENT_MODE", "observer")
    with pytest.raises(PolicyError, match="observer"):
        check_os_security_upgrade(op, confirm=True)


def test_validate_snapshot_name() -> None:
    for ok in ("ab", "agent-20261202-upgrade", "pre_patch-1", "A" + "x" * 39):
        assert validate_snapshot_name(ok) == ok
    for bad in ("", "a", "a" * 41, "1snap", "-snap", "agent.1", "a;b", "a/b", "a b"):
        with pytest.raises(PolicyError, match="Invalid snapshot name"):
            validate_snapshot_name(bad)


def test_pve_snapshot_action_policy() -> None:
    def mk(tier):
        return HostConfig(name="h", ssh_host="h", tier=tier, allowed_vmids=(101,))

    # operational: create direct with agent- prefix; rollback any valid name w/ confirm;
    # delete agent- prefix w/ confirm.
    check_pve_snapshot_action(mk("operational"), 101, "create", "agent-pre", confirm=False)
    with pytest.raises(PolicyError, match="agent-"):
        check_pve_snapshot_action(mk("operational"), 101, "create", "manual-snap", confirm=True)
    check_pve_snapshot_action(mk("operational"), 101, "rollback", "manual-snap", confirm=False)
    check_pve_snapshot_action(mk("operational"), 101, "delete", "agent-pre", confirm=False)
    with pytest.raises(PolicyError, match="agent-"):
        check_pve_snapshot_action(mk("operational"), 101, "delete", "manual-snap", confirm=True)

    # critical: allowed directly in facilitator mode.
    for action, name in (("create", "agent-pre"), ("rollback", "manual-snap"), ("delete", "agent-pre")):
        check_pve_snapshot_action(mk("critical"), 101, action, name, confirm=False)

    # sensitive: all mutations refused.
    for action in ("create", "rollback", "delete"):
        with pytest.raises(PolicyError, match="sensitive"):
            check_pve_snapshot_action(mk("sensitive"), 101, action, "agent-pre", confirm=True)

    # allowlist, vmid, name, and action validation.
    with pytest.raises(PolicyError, match="allowed_vmids"):
        check_pve_snapshot_action(mk("operational"), 999, "create", "agent-pre", confirm=True)
    with pytest.raises(PolicyError, match="Invalid vmid"):
        check_pve_snapshot_action(mk("operational"), 5, "create", "agent-pre", confirm=True)
    with pytest.raises(PolicyError, match="Invalid vmid"):
        check_pve_snapshot_action(mk("operational"), True, "create", "agent-pre", confirm=True)
    with pytest.raises(PolicyError, match="Invalid snapshot name"):
        check_pve_snapshot_action(mk("operational"), 101, "rollback", "-bad", confirm=True)
    with pytest.raises(PolicyError, match="Unsupported"):
        check_pve_snapshot_action(mk("operational"), 101, "prune", "agent-pre", confirm=True)


def test_pve_snapshot_gc_policy(monkeypatch) -> None:
    def mk(tier):
        return HostConfig(name="h", ssh_host="h", tier=tier, allowed_vmids=(101,))

    check_pve_snapshot_gc(mk("operational"), 101, 3, confirm=False)
    check_pve_snapshot_gc(mk("critical"), 101, 3, confirm=False)
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    with pytest.raises(PolicyError, match="confirm=True") as exc_info:
        check_pve_snapshot_gc(mk("operational"), 101, 3, confirm=False)
    payload = _extract_change_request(exc_info.value)
    assert payload["tool"] == "pve_snapshot_gc"
    assert payload["reason"] == "always_confirm"
    assert payload["review_tool"] == "pve_snapshot_list"
    monkeypatch.delenv("INFRA_AGENT_MODE", raising=False)
    with pytest.raises(PolicyError, match="sensitive"):
        check_pve_snapshot_gc(mk("sensitive"), 101, 3, confirm=True)

    with pytest.raises(PolicyError, match="allowed_vmids"):
        check_pve_snapshot_gc(mk("operational"), 999, 3, confirm=True)
    for bad_vmid in (5, True):
        with pytest.raises(PolicyError, match="Invalid vmid"):
            check_pve_snapshot_gc(mk("operational"), bad_vmid, 3, confirm=True)
    for bad_keep in (0, 51, -1, True, "3"):
        with pytest.raises(PolicyError, match="Invalid keep count"):
            check_pve_snapshot_gc(mk("operational"), 101, bad_keep, confirm=True)  # type: ignore[arg-type]


def test_redact_preserves_trailing_newline() -> None:
    clean = "# VM 101\n- OS: Debian 12\n- API_KEY=[REDACTED]\n"
    assert redact_secrets(clean) == clean


def test_pve_notes_set_policy() -> None:
    def mk(tier):
        return HostConfig(name="h", ssh_host="h", tier=tier, allowed_vmids=(101,))

    clean = "# VM 101\n- Role: app\n- DB_PASSWORD=[REDACTED]\n"
    check_pve_notes_set(mk("operational"), 101, clean, confirm=False)
    check_pve_notes_set(mk("operational"), 101, "a" * 16_384, confirm=False)

    check_pve_notes_set(mk("critical"), 101, clean, confirm=False)

    with pytest.raises(PolicyError, match="sensitive"):
        check_pve_notes_set(mk("sensitive"), 101, clean, confirm=True)
    with pytest.raises(PolicyError, match="allowed_vmids"):
        check_pve_notes_set(mk("operational"), 999, clean, confirm=True)
    with pytest.raises(PolicyError, match="Invalid vmid"):
        check_pve_notes_set(mk("operational"), 5, clean, confirm=True)
    with pytest.raises(PolicyError, match="NUL"):
        check_pve_notes_set(mk("operational"), 101, "hi\x00there", confirm=True)
    with pytest.raises(PolicyError, match="16384-byte limit"):
        check_pve_notes_set(mk("operational"), 101, "a" * 16_385, confirm=True)
    # Multi-byte UTF-8: 8193 chars = 16386 bytes > 16384.
    with pytest.raises(PolicyError, match="16384-byte limit"):
        check_pve_notes_set(mk("operational"), 101, "é" * 8193, confirm=True)

    for leaked in (
        "DB_PASSWORD=hunter2\n",
        "postgres://admin:hunter2@db:5432/app",
        "ghp_" + "a" * 36,
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
    ):
        with pytest.raises(PolicyError, match="secrets"):
            check_pve_notes_set(mk("operational"), 101, leaked, confirm=True)


def test_vm_profile_template_is_notes_compatible() -> None:
    from pathlib import Path

    template = (Path(__file__).resolve().parents[1] / "profiles" / "TEMPLATE.md").read_text(encoding="utf-8")
    host = HostConfig(name="pve", ssh_host="pve", tier="operational", allowed_vmids=(101,))
    check_pve_notes_set(host, 101, template, confirm=False)


def test_validate_pve_tags_and_parse() -> None:
    assert validate_pve_tags(["docker", "apps", "docker", "operational"]) == (
        "apps",
        "docker",
        "operational",
    )
    assert validate_pve_tags(["profile-docker", "13", "v1.0_beta"]) == (
        "13",
        "profile-docker",
        "v1.0_beta",
    )
    assert parse_pve_tags_output("Docker;apps; \n") == frozenset({"docker", "apps"})
    assert parse_pve_tags_output("\n") == frozenset()

    for bad in (
        [],
        ["Docker"],
        ["has space"],
        ["semi;colon"],
        ["-leading"],
        ["bad..dot"],
        ["a" * 41],
        [""],
        [f"t{i}" for i in range(13)],
    ):
        with pytest.raises(PolicyError):
            validate_pve_tags(bad)


def test_pve_tags_set_policy(monkeypatch) -> None:
    monkeypatch.setenv("INFRA_AGENT_MODE", "standard")
    mk = lambda tier: HostConfig("pve", "pve", tier, (), (), allowed_vmids=(101,))  # noqa: E731

    assert check_pve_tags_set(mk("operational"), 101, ["docker", "apps"], mode="merge") == (
        "apps",
        "docker",
    )
    assert check_pve_tags_set(mk("operational"), 101, ["apps"], mode="remove") == ("apps",)
    # Facilitator mode (standard) allows direct mutations on non-sensitive hosts.
    check_pve_tags_set(mk("operational"), 101, ["docker"], mode="replace", confirm=False)
    check_pve_tags_set(mk("critical"), 101, ["apps"], mode="merge", confirm=False)

    # supervised mode enforces always_confirm for replace, tofu guests, and removing tofu.
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    with pytest.raises(PolicyError, match="CHANGE_REQUEST:.*tags_replace"):
        check_pve_tags_set(mk("operational"), 101, ["docker"], mode="replace", confirm=False)
    check_pve_tags_set(mk("operational"), 101, ["docker"], mode="replace", confirm=True)

    with pytest.raises(PolicyError, match="tofu"):
        check_pve_tags_set(
            mk("operational"),
            101,
            ["apps"],
            mode="merge",
            confirm=False,
            current_tags=frozenset({"docker", "tofu"}),
        )
    check_pve_tags_set(
        mk("operational"),
        101,
        ["apps"],
        mode="merge",
        confirm=True,
        current_tags=frozenset({"docker", "tofu"}),
    )

    with pytest.raises(PolicyError, match="tofu"):
        check_pve_tags_set(mk("operational"), 101, ["tofu"], mode="remove", confirm=False)

    with pytest.raises(PolicyError, match="confirm=True"):
        check_pve_tags_set(mk("critical"), 101, ["apps"], mode="merge", confirm=False)
    with pytest.raises(PolicyError, match="confirm=True"):
        check_pve_tags_set(mk("operational"), 101, ["apps"], mode="merge", confirm=False)

    monkeypatch.setenv("INFRA_AGENT_MODE", "standard")
    with pytest.raises(PolicyError, match="sensitive"):
        check_pve_tags_set(mk("sensitive"), 101, ["apps"], mode="merge", confirm=True)
    with pytest.raises(PolicyError, match="allowed_vmids"):
        check_pve_tags_set(mk("operational"), 999, ["apps"], mode="merge", confirm=True)
    with pytest.raises(PolicyError, match="Unsupported tag mode"):
        check_pve_tags_set(mk("operational"), 101, ["apps"], mode="append", confirm=True)

    monkeypatch.setenv("INFRA_AGENT_MODE", "observer")
    with pytest.raises(PolicyError, match="observer"):
        check_pve_tags_set(mk("operational"), 101, ["apps"], mode="merge", confirm=True)


def test_load_hosts_stack_roots_and_repo_prefixes(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text(
        "hosts:\n  a:\n    ssh_host: a\n    tier: operational\n"
        "    allowed_stack_roots: [apps]\n"
        "    allowed_repo_prefixes: ['git@github.com:org/']\n"
    )
    h = load_hosts(f)["a"]
    assert h.allowed_stack_roots == ("apps",)
    assert h.allowed_repo_prefixes == ("git@github.com:org/",)

    f_sens_roots = tmp_path / "s1.yaml"
    f_sens_roots.write_text("hosts:\n  a:\n    ssh_host: a\n    allowed_stack_roots: [apps]\n")
    with pytest.raises(PolicyError, match="allowed_stack_roots"):
        load_hosts(f_sens_roots)

    f_sens_repos = tmp_path / "s2.yaml"
    f_sens_repos.write_text("hosts:\n  a:\n    ssh_host: a\n    allowed_repo_prefixes: ['https://github.com/org/']\n")
    with pytest.raises(PolicyError, match="allowed_repo_prefixes"):
        load_hosts(f_sens_repos)


def test_check_stack_bootstrap_policy() -> None:
    def mk(tier, roots=("apps",), prefixes=("git@github.com:org/",)):
        return HostConfig(
            name="h",
            ssh_host="h",
            tier=tier,
            allowed_stack_roots=roots,
            allowed_repo_prefixes=prefixes,
        )

    clean_compose = "services:\n  web:\n    image: nginx:alpine\n"
    check_stack_bootstrap(mk("operational"), "apps", "myapp", "git", repo_url="git@github.com:org/myapp.git")
    check_stack_bootstrap(mk("operational"), "apps", "myapp", "compose", compose_yaml=clean_compose)

    # critical allowed directly in facilitator mode
    check_stack_bootstrap(
        mk("critical"), "apps", "myapp", "compose", compose_yaml=clean_compose, confirm=False
    )

    # sensitive denied
    with pytest.raises(PolicyError, match="sensitive"):
        check_stack_bootstrap(
            mk("sensitive"), "apps", "myapp", "compose", compose_yaml=clean_compose, confirm=True
        )

    # invalid identifiers and source
    with pytest.raises(PolicyError, match="Invalid root"):
        check_stack_bootstrap(mk("operational"), "../etc", "myapp", "compose", compose_yaml=clean_compose)
    with pytest.raises(PolicyError, match="Invalid stack"):
        check_stack_bootstrap(mk("operational"), "apps", "-rf", "compose", compose_yaml=clean_compose)
    with pytest.raises(PolicyError, match="Unsupported bootstrap source"):
        check_stack_bootstrap(mk("operational"), "apps", "myapp", "tarball")

    # root allowlist
    with pytest.raises(PolicyError, match="allowed_stack_roots"):
        check_stack_bootstrap(mk("operational"), "other", "myapp", "compose", compose_yaml=clean_compose)

    # git repo_url validation & prefix allowlist
    with pytest.raises(PolicyError, match="Invalid repo_url"):
        check_stack_bootstrap(mk("operational"), "apps", "myapp", "git", repo_url="")
    with pytest.raises(PolicyError, match="Invalid repo_url"):
        check_stack_bootstrap(mk("operational"), "apps", "myapp", "git", repo_url="--upload-pack=evil")
    with pytest.raises(PolicyError, match="Invalid repo_url"):
        check_stack_bootstrap(mk("operational"), "apps", "myapp", "git", repo_url="git@github.com:org/a b")
    with pytest.raises(PolicyError, match="allowed_repo_prefixes"):
        check_stack_bootstrap(mk("operational"), "apps", "myapp", "git", repo_url="https://evil.com/org/myapp.git")
    # Empty prefixes allows any valid repo_url in facilitator mode.
    check_stack_bootstrap(
        mk("operational", prefixes=()),
        "apps",
        "myapp",
        "git",
        repo_url="git@github.com:org/myapp.git",
    )

    # compose_yaml validation: empty, NUL, size, secrets
    with pytest.raises(PolicyError, match="required"):
        check_stack_bootstrap(mk("operational"), "apps", "myapp", "compose", compose_yaml="   ")
    with pytest.raises(PolicyError, match="NUL"):
        check_stack_bootstrap(mk("operational"), "apps", "myapp", "compose", compose_yaml="services:\x00:")
    with pytest.raises(PolicyError, match="65536-byte limit"):
        check_stack_bootstrap(mk("operational"), "apps", "myapp", "compose", compose_yaml="a" * 65_537)
    for leaked in (
        "services:\n  web:\n    environment:\n      DB_PASSWORD=hunter2\n",
        "services:\n  web:\n    environment:\n      TOKEN: ghp_" + "a" * 36 + "\n",
    ):
        with pytest.raises(PolicyError, match="secrets"):
            check_stack_bootstrap(mk("operational"), "apps", "myapp", "compose", compose_yaml=leaked)


def test_check_self_update_policy() -> None:
    op = HostConfig(name="w", ssh_host="w", tier="operational")
    crit = HostConfig(name="c", ssh_host="c", tier="critical")
    sens = HostConfig(name="v", ssh_host="v", tier="sensitive")

    check_self_update(op, confirm=False)
    check_self_update(crit, confirm=False)
    with pytest.raises(PolicyError, match="sensitive"):
        check_self_update(sens, confirm=True)


def test_load_hosts_stack_repos_validation(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text(
        "hosts:\n  a:\n    ssh_host: a\n    tier: operational\n"
        "    allowed_stacks: [app]\n"
        "    allowed_repo_prefixes: ['https://github.com/org/']\n"
        "    stack_repos:\n      app: https://github.com/org/app.git\n"
    )
    h = load_hosts(f)["a"]
    assert h.stack_repos == {"app": "https://github.com/org/app.git"}

    bad_cases = (
        (
            "tier: sensitive\n    allowed_stacks: [app]\n"
            "    stack_repos: {app: 'https://github.com/org/app.git'}",
            "stack_repos",
        ),
        (
            "tier: operational\n    allowed_stacks: [app]\n    stack_repos: [app]",
            "mapping",
        ),
        (
            "tier: operational\n    allowed_stacks: [app]\n"
            "    allowed_repo_prefixes: ['https://github.com/org/']\n"
            "    stack_repos: {'../x': 'https://github.com/org/x.git'}",
            "Invalid stack",
        ),
        (
            "tier: operational\n    allowed_stacks: [app]\n"
            "    allowed_repo_prefixes: ['https://github.com/org/']\n"
            "    stack_repos: {other: 'https://github.com/org/other.git'}",
            "allowed_stacks",
        ),
        (
            "tier: operational\n    allowed_stacks: [app]\n"
            "    allowed_repo_prefixes: ['https://github.com/org/']\n"
            "    stack_repos: {app: 'https://evil.com/org/app.git'}",
            "allowed_repo_prefixes",
        ),
        (
            "tier: operational\n    allowed_stacks: [app]\n"
            "    allowed_repo_prefixes: ['https://']\n"
            "    stack_repos: {app: 'https://user:secret@github.com/org/app.git'}",
            "embedded credentials",
        ),
    )
    for body, match in bad_cases:
        f.write_text(f"hosts:\n  a:\n    ssh_host: a\n    {body}\n")
        with pytest.raises(PolicyError, match=match):
            load_hosts(f)


def test_check_stack_bootstrap_bundle_and_sync_policy() -> None:
    from pathlib import Path

    ctl_text = (Path(__file__).resolve().parents[1] / "remote" / "infra-agent-ctl").read_text()
    assert f"GIT_BUNDLE_MAX_BYTES={_GIT_BUNDLE_MAX_BYTES}" in ctl_text

    def mk(tier, stacks=("app",), prefixes=("https://github.com/org/",), repos=None):
        return HostConfig(
            name="h",
            ssh_host="h",
            tier=tier,
            allowed_stacks=stacks,
            allowed_repo_prefixes=prefixes,
            allowed_stack_roots=("apps",),
            stack_repos=repos if repos is not None else {"app": "https://github.com/org/app.git"},
        )

    # stack_bootstrap(source="bundle")
    check_stack_bootstrap(
        mk("operational"), "apps", "app", "bundle", repo_url="https://github.com/org/app.git"
    )
    check_stack_bootstrap(
        mk("critical"), "apps", "app", "bundle", repo_url="https://github.com/org/app.git"
    )
    with pytest.raises(PolicyError, match="sensitive"):
        check_stack_bootstrap(
            mk("sensitive"),
            "apps",
            "app",
            "bundle",
            repo_url="https://github.com/org/app.git",
            confirm=True,
        )
    with pytest.raises(PolicyError, match="Invalid branch"):
        check_stack_bootstrap(
            mk("operational"),
            "apps",
            "app",
            "bundle",
            repo_url="https://github.com/org/app.git",
            branch="-bad",
        )
    with pytest.raises(PolicyError, match="embedded credentials"):
        check_stack_bootstrap(
            mk("operational", prefixes=("https://",)),
            "apps",
            "app",
            "bundle",
            repo_url="https://user:pass@github.com/org/app.git",
        )

    # check_stack_sync
    assert check_stack_sync(mk("operational"), "app") == "https://github.com/org/app.git"
    assert (
        check_stack_sync(mk("operational"), "app", repo_url="https://github.com/org/other.git")
        == "https://github.com/org/other.git"
    )
    assert check_stack_sync(mk("critical"), "app", confirm=False) == "https://github.com/org/app.git"
    with pytest.raises(PolicyError, match="sensitive"):
        check_stack_sync(mk("sensitive"), "app", confirm=True)
    with pytest.raises(PolicyError, match="allowed_stacks"):
        check_stack_sync(mk("operational"), "other", repo_url="https://github.com/org/other.git")
    with pytest.raises(PolicyError, match="stack_repos"):
        check_stack_sync(mk("operational", repos={}), "app")
    with pytest.raises(PolicyError, match="allowed_repo_prefixes"):
        check_stack_sync(mk("operational"), "app", repo_url="https://evil.com/org/app.git")
    with pytest.raises(PolicyError, match="Invalid branch"):
        check_stack_sync(mk("operational"), "app", branch="../main")


def test_operation_mode_validation(monkeypatch) -> None:
    from infra_agent_mcp.policy import get_operation_mode

    monkeypatch.delenv("INFRA_AGENT_MODE", raising=False)
    assert get_operation_mode() == "standard"
    monkeypatch.setenv("INFRA_AGENT_MODE", "")
    assert get_operation_mode() == "standard"
    monkeypatch.setenv("INFRA_AGENT_MODE", "  SUPERVISED ")
    assert get_operation_mode() == "supervised"
    for valid in ("observer", "supervised", "standard", "autonomous"):
        monkeypatch.setenv("INFRA_AGENT_MODE", valid)
        assert get_operation_mode() == valid
    monkeypatch.setenv("INFRA_AGENT_MODE", "yolo")
    with pytest.raises(PolicyError, match="Invalid INFRA_AGENT_MODE"):
        get_operation_mode()


def test_operation_mode_observer_and_supervised_and_autonomous(monkeypatch) -> None:
    op = HostConfig(
        name="worker",
        ssh_host="worker-ssh",
        tier="operational",
        allowed_stacks=("app",),
        restart_units=("caddy",),
        allowed_vmids=(101,),
        allowed_stack_roots=("apps",),
        allowed_repo_prefixes=("https://github.com/org/",),
        stack_repos={"app": "https://github.com/org/app.git"},
    )
    crit = HostConfig(
        name="core",
        ssh_host="core-ssh",
        tier="critical",
        allowed_stacks=("app",),
        restart_units=("caddy",),
        allowed_vmids=(101,),
        allowed_stack_roots=("apps",),
        allowed_repo_prefixes=("https://github.com/org/",),
        stack_repos={"app": "https://github.com/org/app.git"},
    )
    sens = HostConfig(name="vault", ssh_host="vault-ssh", tier="sensitive")

    # observer: blocks all mutations even on operational with confirm=True
    monkeypatch.setenv("INFRA_AGENT_MODE", "observer")
    for fn in (
        lambda: check_stack_apply(op, "app", "restart", confirm=True),
        lambda: check_stack_bootstrap(
            op, "apps", "new", "compose", compose_yaml="services: {}", confirm=True
        ),
        lambda: check_stack_sync(op, "app", confirm=True),
        lambda: check_unit_restart(op, "caddy", confirm=True),
        lambda: check_docker_prune(op, confirm=True),
        lambda: check_pve_guest_action(op, 101, "start", confirm=True),
        lambda: check_pve_snapshot_action(op, 101, "create", "agent-pre", confirm=True),
        lambda: check_pve_notes_set(op, 101, "ok", confirm=True),
        lambda: check_self_update(op, confirm=True),
    ):
        with pytest.raises(PolicyError, match="observer"):
            fn()

    # supervised: requires confirm=True even on operational; sensitive stays denied
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    for fn in (
        lambda: check_stack_apply(op, "app", "restart", confirm=False),
        lambda: check_stack_bootstrap(
            op, "apps", "new", "compose", compose_yaml="services: {}", confirm=False
        ),
        lambda: check_stack_sync(op, "app", confirm=False),
        lambda: check_unit_restart(op, "caddy", confirm=False),
        lambda: check_docker_prune(op, confirm=False),
        lambda: check_pve_guest_action(op, 101, "start", confirm=False),
        lambda: check_pve_snapshot_action(op, 101, "create", "agent-pre", confirm=False),
        lambda: check_pve_notes_set(op, 101, "ok", confirm=False),
    ):
        with pytest.raises(PolicyError, match="confirm=True"):
            fn()
    check_stack_apply(op, "app", "restart", confirm=True)
    check_stack_sync(op, "app", confirm=True)
    check_unit_restart(op, "caddy", confirm=True)
    check_docker_prune(op, confirm=True)
    check_pve_guest_action(op, 101, "start", confirm=True)
    check_pve_snapshot_action(op, 101, "create", "agent-pre", confirm=True)
    check_pve_notes_set(op, 101, "ok", confirm=True)
    with pytest.raises(PolicyError, match="sensitive"):
        check_docker_prune(sens, confirm=True)

    # autonomous: preserves P0 guardrails (sensitive, explicit allowlists, redaction)
    monkeypatch.setenv("INFRA_AGENT_MODE", "autonomous")
    with pytest.raises(PolicyError, match="sensitive"):
        check_docker_prune(sens, confirm=True)
    check_stack_apply(crit, "app", "restart", confirm=False)
    with pytest.raises(PolicyError, match="allowed_stacks"):
        check_stack_apply(op, "other", "restart", confirm=True)
    check_stack_apply(op, "app", "restart", confirm=False)


def test_load_hosts_merges_generated_satellite_and_enforces_invariants(tmp_path) -> None:
    from infra_agent_mcp.policy import generated_hosts_path, register_bootstrapped_stack

    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(
        "hosts:\n"
        "  worker:\n"
        "    ssh_host: worker-ssh\n"
        "    tier: operational\n"
        "    allowed_stacks: [app]\n"
        "    allowed_stack_roots: [apps]\n"
        "    allowed_repo_prefixes: ['https://github.com/org/']\n"
        "    stack_repos:\n"
        "      app: https://github.com/org/app.git\n"
        "  vault:\n"
        "    ssh_host: vault-ssh\n"
        "    tier: sensitive\n"
    )
    sat = generated_hosts_path(cfg)
    sat.write_text(
        "hosts:\n"
        "  worker:\n"
        "    allowed_stacks: [api, app]\n"
        "    stack_repos:\n"
        "      app: https://github.com/org/override.git\n"
        "      api: https://github.com/org/api.git\n"
    )
    hosts = load_hosts(cfg)
    assert hosts["worker"].allowed_stacks == ("app", "api")
    assert hosts["worker"].stack_repos == {
        "app": "https://github.com/org/app.git",
        "api": "https://github.com/org/api.git",
    }

    # Protected fields in satellite file must fail closed.
    for bad_field in (
        "tier: operational",
        "ssh_host: evil-ssh",
        "allowed_stack_roots: [root2]",
        "allowed_repo_prefixes: ['https://evil.com/']",
    ):
        sat.write_text(f"hosts:\n  worker:\n    {bad_field}\n")
        with pytest.raises(PolicyError, match="protected fields"):
            load_hosts(cfg)

    # Satellite additions to sensitive hosts must fail closed.
    sat.write_text("hosts:\n  vault:\n    allowed_stacks: [secretapp]\n")
    with pytest.raises(PolicyError, match="sensitive"):
        load_hosts(cfg)

    sat.unlink()
    assert register_bootstrapped_stack(
        cfg, "worker", "web", repo_url="https://github.com/org/web.git"
    )
    assert not register_bootstrapped_stack(
        cfg, "worker", "web", repo_url="https://github.com/org/web.git"
    )
    assert not register_bootstrapped_stack(cfg, "vault", "nope")
    hosts2 = load_hosts(cfg)
    assert "web" in hosts2["worker"].allowed_stacks
    assert hosts2["worker"].stack_repos["web"] == "https://github.com/org/web.git"


def test_check_stack_env_set_validation_and_tiers(monkeypatch) -> None:
    from infra_agent_mcp.policy import _ENV_FILE_MAX_BYTES, check_stack_env_set

    op = HostConfig(name="worker", ssh_host="worker-ssh", tier="operational", allowed_stacks=("app",))
    crit = HostConfig(name="core", ssh_host="core-ssh", tier="critical", allowed_stacks=("app",))
    sens = HostConfig(name="vault", ssh_host="vault-ssh", tier="sensitive", allowed_stacks=("app",))

    valid_env = "# comment\nDB_PASS=super_secret_123\nAPI_KEY=abc\n"
    assert check_stack_env_set(op, "app", valid_env) == ["DB_PASS", "API_KEY"]

    assert check_stack_env_set(crit, "app", valid_env, confirm=False) == ["DB_PASS", "API_KEY"]

    with pytest.raises(PolicyError, match="sensitive"):
        check_stack_env_set(sens, "app", valid_env, confirm=True)

    with pytest.raises(PolicyError, match="allowed_stacks"):
        check_stack_env_set(op, "other", valid_env)

    with pytest.raises(PolicyError, match="NUL"):
        check_stack_env_set(op, "app", "A=1\x00\n")

    with pytest.raises(PolicyError, match=f"{_ENV_FILE_MAX_BYTES}-byte"):
        check_stack_env_set(op, "app", "A=" + ("x" * _ENV_FILE_MAX_BYTES))

    for bad_env in ("", "# only comment\n", "NO_EQUALS_HERE\n", "123BAD=val\n", "BAD-KEY=val\n"):
        with pytest.raises(PolicyError):
            check_stack_env_set(op, "app", bad_env)

    monkeypatch.setenv("INFRA_AGENT_MODE", "observer")
    with pytest.raises(PolicyError, match="observer"):
        check_stack_env_set(op, "app", valid_env, confirm=True)


def test_validate_since_and_log_grep() -> None:
    from infra_agent_mcp.policy import validate_log_grep, validate_since

    assert validate_since("") == ""
    for valid in ("30s", "15m", "1h", "24h", "7d"):
        assert validate_since(valid) == valid
    for bad in ("0h", "00m", "-1h", "1h;id", "1w", "10000s", "1 hour"):
        with pytest.raises(PolicyError):
            validate_since(bad)

    assert validate_log_grep("") == ""
    for valid in ("502", "timeout", "ECONNREFUSED", "/api/v1/health", "worker_1:err"):
        assert validate_log_grep(valid) == valid
    for bad in ("-e", "--help", "a b", "foo;id", "a*b", "x" * 65):
        with pytest.raises(PolicyError):
            validate_log_grep(bad)


def test_maintenance_windows_parsing_and_defaults(tmp_path) -> None:
    f = tmp_path / "h.yaml"
    f.write_text(
        "hosts:\n  worker:\n    ssh_host: worker\n    tier: operational\n"
        "    maintenance_windows: ['02:00-05:00', '23:00-01:30']\n"
    )
    h = load_hosts(f)["worker"]
    assert h.maintenance_windows == ("02:00-05:00", "23:00-01:30")
    assert h.timezone == "America/Sao_Paulo"

    # Invalid timezone fails closed
    f.write_text(
        "hosts:\n  worker:\n    ssh_host: worker\n    tier: operational\n"
        "    timezone: Mars/Olympus\n"
    )
    with pytest.raises(PolicyError, match="invalid timezone"):
        load_hosts(f)

    # Invalid window formats fail closed
    for bad_win in ("2:00-05:00", "25:00-01:00", "02:00-02:00", "02:00"):
        f.write_text(
            "hosts:\n  worker:\n    ssh_host: worker\n    tier: operational\n"
            f"    maintenance_windows: ['{bad_win}']\n"
        )
        with pytest.raises(PolicyError):
            load_hosts(f)

    # Sensitive host rejects maintenance_windows
    f.write_text(
        "hosts:\n  vault:\n    ssh_host: vault\n    tier: sensitive\n"
        "    maintenance_windows: ['02:00-05:00']\n"
    )
    with pytest.raises(PolicyError, match="sensitive"):
        load_hosts(f)


def test_is_in_maintenance_window_and_enforcement(monkeypatch) -> None:
    from datetime import datetime
    from zoneinfo import ZoneInfo

    from infra_agent_mcp.policy import is_in_maintenance_window

    sp = ZoneInfo("America/Sao_Paulo")
    host = HostConfig(
        name="worker",
        ssh_host="worker",
        tier="operational",
        allowed_stacks=("app",),
        maintenance_windows=("02:00-05:00", "23:00-01:00"),
        timezone="America/Sao_Paulo",
    )

    assert is_in_maintenance_window(host, datetime(2026, 12, 14, 2, 0, tzinfo=sp)) is True
    assert is_in_maintenance_window(host, datetime(2026, 12, 14, 4, 59, tzinfo=sp)) is True
    # Half-open end boundary is outside
    assert is_in_maintenance_window(host, datetime(2026, 12, 14, 5, 0, tzinfo=sp)) is False
    # Midnight wrap
    assert is_in_maintenance_window(host, datetime(2026, 12, 14, 23, 30, tzinfo=sp)) is True
    assert is_in_maintenance_window(host, datetime(2026, 12, 15, 0, 45, tzinfo=sp)) is True
    assert is_in_maintenance_window(host, datetime(2026, 12, 15, 1, 0, tzinfo=sp)) is False

    # Outside window requires confirm=True in supervised mode; facilitator standard allows direct
    monkeypatch.setattr("infra_agent_mcp.policy.is_in_maintenance_window", lambda _h: False)
    check_stack_apply(host, "app", "up", confirm=False)
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    with pytest.raises(PolicyError, match="maintenance_windows"):
        check_stack_apply(host, "app", "up", confirm=False)
    check_stack_apply(host, "app", "up", confirm=True)

    monkeypatch.setattr("infra_agent_mcp.policy.is_in_maintenance_window", lambda _h: True)
    with pytest.raises(PolicyError, match="supervised"):
        check_stack_apply(host, "app", "up", confirm=False)


def test_load_hosts_snapshot_fields_and_validation(tmp_path) -> None:
    cfg = tmp_path / "hosts.yaml"
    cfg.write_text(
        """
hosts:
  pve-node:
    ssh_host: pve-node
    tier: operational
    allowed_vmids: [101]
  worker:
    ssh_host: worker
    tier: operational
    pve_host: pve-node
    pve_vmid: 101
    snapshot_max_age_hours: 4.5
  worker-default:
    ssh_host: worker-default
    tier: operational
    pve_host: pve-node
    pve_vmid: 102
""",
        encoding="utf-8",
    )
    hosts = load_hosts(cfg)
    assert hosts["worker"].pve_host == "pve-node"
    assert hosts["worker"].pve_vmid == 101
    assert hosts["worker"].snapshot_max_age_hours == 4.5
    assert hosts["worker-default"].snapshot_max_age_hours == 2.0

    for bad_yaml in [
        "hosts:\n  w:\n    ssh_host: w\n    tier: operational\n    pve_host: w\n",
        "hosts:\n  w:\n    ssh_host: w\n    tier: operational\n    pve_vmid: 101\n",
        "hosts:\n  w:\n    ssh_host: w\n    tier: operational\n    pve_host: missing\n    pve_vmid: 101\n",
        "hosts:\n  pve:\n    ssh_host: pve\n    tier: operational\n"
        "  w:\n    ssh_host: w\n    tier: operational\n    pve_host: pve\n    pve_vmid: 5\n",
        "hosts:\n  w:\n    ssh_host: w\n    tier: operational\n    snapshot_max_age_hours: 0\n",
        "hosts:\n  w:\n    ssh_host: w\n    tier: operational\n    snapshot_max_age_hours: true\n",
        "hosts:\n  pve:\n    ssh_host: pve\n    tier: operational\n"
        "  s:\n    ssh_host: s\n    tier: sensitive\n    pve_host: pve\n    pve_vmid: 101\n",
        "hosts:\n  s:\n    ssh_host: s\n    tier: sensitive\n    snapshot_max_age_hours: 2\n",
    ]:
        cfg.write_text(bad_yaml, encoding="utf-8")
        with pytest.raises(PolicyError):
            load_hosts(cfg)


def test_parse_pve_snapshots_and_recent_agent_snapshot() -> None:
    from datetime import datetime
    from zoneinfo import ZoneInfo

    from infra_agent_mcp.parsers import latest_recent_agent_snapshot, parse_pve_snapshots

    raw = (
        "`-> manual-snap                2026-12-14 11:45:00       manual\n"
        " `-> agent-20261214-stale      2026-12-14 08:00:00       old\n"
        " |-> agent-20261214-fresh      2026-12-14 11:00:00       pre-deploy\n"
        " `-> current                   no-more-keys              You are here!\n"
    )
    snaps = parse_pve_snapshots(raw)
    assert [s.name for s in snaps] == [
        "manual-snap",
        "agent-20261214-stale",
        "agent-20261214-fresh",
        "current",
    ]
    assert snaps[3].snaptime is None

    tz = ZoneInfo("America/Sao_Paulo")
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=tz)
    recent = latest_recent_agent_snapshot(snaps, max_age_hours=2.0, now=now)
    assert recent is not None
    assert recent.name == "agent-20261214-fresh"
    assert latest_recent_agent_snapshot(snaps, max_age_hours=0.5, now=now) is None
    assert latest_recent_agent_snapshot([snaps[0], snaps[3]], max_age_hours=24.0, now=now) is None


def _extract_change_request(err: PolicyError) -> dict[str, object]:
    import json

    for line in str(err).splitlines():
        if line.startswith("CHANGE_REQUEST: "):
            return json.loads(line.removeprefix("CHANGE_REQUEST: "))
    raise AssertionError(f"Missing CHANGE_REQUEST line in: {err}")


def test_change_request_payload_reasons_and_all_mutating_checks(monkeypatch) -> None:
    from infra_agent_mcp.policy import check_stack_env_set

    monkeypatch.delenv("INFRA_AGENT_MODE", raising=False)
    op = HostConfig(
        name="worker",
        ssh_host="worker",
        tier="operational",
        allowed_stacks=("app",),
        allowed_stack_roots=("apps",),
        allowed_repo_prefixes=("https://github.com/org/",),
        stack_repos={"app": "https://github.com/org/app.git"},
        restart_units=("caddy",),
        allowed_vmids=(101,),
    )
    crit = HostConfig(
        name="core",
        ssh_host="core",
        tier="critical",
        allowed_stacks=("mon",),
        allowed_stack_roots=("apps",),
        allowed_repo_prefixes=("https://github.com/org/",),
        stack_repos={"mon": "https://github.com/org/mon.git"},
        restart_units=("vector",),
        allowed_vmids=(102,),
    )

    # Verify CHANGE_REQUEST payload reasons in supervised mode
    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")

    # 1. always_confirm
    with pytest.raises(PolicyError) as exc_info:
        check_stack_apply(op, "app", "down", confirm=False)
    assert _extract_change_request(exc_info.value) == {
        "type": "CHANGE_REQUEST",
        "tool": "stack_apply",
        "host": "worker",
        "tier": "operational",
        "mode": "supervised",
        "target": "app",
        "action": "down",
        "reason": "always_confirm",
        "review_tool": "stack_plan",
        "confirm_param": "confirm=True",
    }

    # 2. critical_tier
    with pytest.raises(PolicyError) as exc_info:
        check_stack_apply(crit, "mon", "restart", confirm=False)
    assert _extract_change_request(exc_info.value)["reason"] == "critical_tier"

    # 3. supervised_mode
    with pytest.raises(PolicyError) as exc_info:
        check_stack_apply(op, "app", "restart", confirm=False)
    payload = _extract_change_request(exc_info.value)
    assert payload["reason"] == "supervised_mode"
    assert payload["mode"] == "supervised"

    # 4. outside_maintenance_window
    windowed = HostConfig(
        name="win",
        ssh_host="win",
        tier="operational",
        allowed_stacks=("app",),
        maintenance_windows=("02:00-04:00",),
    )
    monkeypatch.setattr("infra_agent_mcp.policy.is_in_maintenance_window", lambda _h: False)
    with pytest.raises(PolicyError) as exc_info:
        check_stack_apply(windowed, "app", "up", confirm=False)
    assert _extract_change_request(exc_info.value)["reason"] == "outside_maintenance_window"

    # Verify all remaining mutating check_* functions emit expected tool/target/action/review_tool
    cases = [
        (
            lambda: check_stack_bootstrap(
                crit, "apps", "newapp", "compose", compose_yaml="services: {}", confirm=False
            ),
            {"tool": "stack_bootstrap", "target": "newapp", "action": "compose", "review_tool": None},
        ),
        (
            lambda: check_stack_sync(crit, "mon", confirm=False),
            {"tool": "stack_sync", "target": "mon", "action": "sync", "review_tool": "stack_plan"},
        ),
        (
            lambda: check_stack_env_set(crit, "mon", "FOO=bar\n", confirm=False),
            {"tool": "stack_env_set", "target": "mon", "action": "env_set", "review_tool": None},
        ),
        (
            lambda: check_unit_restart(crit, "vector", confirm=False),
            {"tool": "unit_restart", "target": "vector", "action": "restart", "review_tool": "service_logs"},
        ),
        (
            lambda: check_docker_prune(crit, confirm=False),
            {"tool": "docker_prune", "target": "core", "action": "prune", "review_tool": "host_vitals"},
        ),
        (
            lambda: check_pve_guest_action(op, 101, "stop", confirm=False),
            {"tool": "pve_guest_action", "target": "101", "action": "stop", "review_tool": "pve_status"},
        ),
        (
            lambda: check_pve_snapshot_action(op, 101, "rollback", "agent-pre", confirm=False),
            {
                "tool": "pve_snapshot_action",
                "target": "101:agent-pre",
                "action": "rollback",
                "review_tool": "pve_snapshot_list",
            },
        ),
        (
            lambda: check_pve_notes_set(crit, 102, "ok", confirm=False),
            {"tool": "pve_notes_set", "target": "102", "action": "notes_set", "review_tool": "pve_notes_get"},
        ),
        (
            lambda: check_self_update(op, confirm=False),
            {"tool": "self_update", "target": "worker", "action": "self_update", "review_tool": None},
        ),
    ]
    for fn, expected in cases:
        with pytest.raises(PolicyError) as exc_info:
            fn()
        actual = _extract_change_request(exc_info.value)
        for key, val in expected.items():
            assert actual[key] == val


def test_empty_allowlists_permitted_in_facilitator_mode() -> None:
    op = HostConfig(name="flex", ssh_host="flex", tier="operational")
    check_stack_apply(op, "any-stack", "up", confirm=False)
    check_stack_rollback(op, "any-stack", confirm=False)
    check_unit_restart(op, "nginx", confirm=False)
    check_pve_guest_action(op, 105, "start", confirm=False)
    check_pve_snapshot_action(op, 105, "create", "agent-pre", confirm=False)
    check_pve_notes_set(op, 105, "# notes", confirm=False)
    check_stack_bootstrap(op, "apps", "newapp", "git", repo_url="https://github.com/org/newapp.git")


def test_check_host_exec_policy(monkeypatch) -> None:
    from infra_agent_mcp.policy import _HOST_EXEC_MAX_BYTES, check_host_exec

    op = HostConfig(name="worker", ssh_host="worker", tier="operational")
    sens = HostConfig(name="vault", ssh_host="vault", tier="sensitive")

    assert check_host_exec(op, "uptime", timeout_s=30) == 30
    assert check_host_exec(op, "uptime", timeout_s=999) == 180

    with pytest.raises(PolicyError, match="sensitive"):
        check_host_exec(sens, "uptime", confirm=True)
    with pytest.raises(PolicyError, match="non-empty"):
        check_host_exec(op, "   ")
    with pytest.raises(PolicyError, match="NUL"):
        check_host_exec(op, "echo\x00hi")
    with pytest.raises(PolicyError, match=f"{_HOST_EXEC_MAX_BYTES}-byte"):
        check_host_exec(op, "x" * (_HOST_EXEC_MAX_BYTES + 1))
    with pytest.raises(PolicyError, match="Invalid timeout_s"):
        check_host_exec(op, "uptime", timeout_s=0)
    with pytest.raises(PolicyError, match="Invalid timeout_s"):
        check_host_exec(op, "uptime", timeout_s=True)

    monkeypatch.setenv("INFRA_AGENT_MODE", "supervised")
    with pytest.raises(PolicyError, match="confirm=True"):
        check_host_exec(op, "uptime", confirm=False)
    assert check_host_exec(op, "uptime", confirm=True) == 30

    restricted = HostConfig(
        name="scoped", ssh_host="scoped", tier="operational", allowed_stacks=("app",)
    )
    assert check_host_exec(restricted, "pwd", confirm=True, stack="app") == 30
    with pytest.raises(PolicyError, match="not in allowed_stacks"):
        check_host_exec(restricted, "pwd", confirm=True, stack="other")
    with pytest.raises(PolicyError, match="Invalid stack"):
        check_host_exec(op, "pwd", confirm=True, stack="-bad")


def test_register_generated_host_and_load(tmp_path, monkeypatch) -> None:
    from infra_agent_mcp.policy import load_hosts, register_generated_host

    hosts_yaml = tmp_path / "hosts.yaml"
    hosts_yaml.write_text(
        "hosts:\n  pve:\n    ssh_host: 10.0.0.10\n    tier: operational\n",
        encoding="utf-8",
    )

    sat_path = register_generated_host(
        hosts_yaml,
        name="new-vm",
        ssh_host="ubuntu@10.0.0.50",
        tier="operational",
        pve_host="pve",
        pve_vmid=150,
        role="docker",
    )
    assert sat_path.name == "hosts.generated.yaml"
    loaded = load_hosts(hosts_yaml)
    assert "new-vm" in loaded
    assert loaded["new-vm"].ssh_host == "ubuntu@10.0.0.50"
    assert loaded["new-vm"].pve_host == "pve"
    assert loaded["new-vm"].pve_vmid == 150

    with pytest.raises(PolicyError, match="already defined in primary inventory"):
        register_generated_host(hosts_yaml, name="pve", ssh_host="10.0.0.99")

    monkeypatch.setenv("INFRA_AGENT_MODE", "observer")
    with pytest.raises(PolicyError, match="observer"):
        register_generated_host(hosts_yaml, name="vm2", ssh_host="10.0.0.51")


def test_validate_bao_secret_path_and_token_redaction() -> None:
    from infra_agent_mcp.policy import validate_bao_secret_path

    assert validate_bao_secret_path("secret/apps/prod/whatsapp-api") == "secret/apps/prod/whatsapp-api"
    with pytest.raises(PolicyError, match="Invalid OpenBao path"):
        validate_bao_secret_path("secret/../sys/seal")

    sample = "service=bao hvs.CAESIFakeOpenBaoToken1234567890 hvb.AAAAABBBBBCCCCCDDDD hvr.1234567890abcdef"
    redacted = redact_secrets(sample)
    assert "hvs." not in redacted
    assert "hvb." not in redacted
    assert "hvr." not in redacted
    assert "[REDACTED_TOKEN]" in redacted


def test_validate_job_id_and_async_stack_policy() -> None:
    from infra_agent_mcp.policy import validate_job_id

    validate_job_id("job-20261220T175000Z-a1b2c3")
    for bad in ("", "short", "-leading", "dot.name", "../escape", "a" * 65):
        with pytest.raises(PolicyError, match="Invalid job_id"):
            validate_job_id(bad)

    host = HostConfig(
        name="worker",
        ssh_host="worker",
        tier="operational",
        allowed_stacks=("app",),
        allowed_repo_prefixes=("https://github.com/org/",),
        stack_repos={"app": "https://github.com/org/app.git"},
    )
    assert check_stack_apply(host, "app", "up-build", confirm=False, async_job=True) == ()
    assert check_stack_apply(host, "app", "deploy", confirm=False, async_job=True) == ()
    assert check_stack_apply(host, "app", "build", confirm=False, async_job=True) == ()
    for sync_only in ("pull", "up", "restart", "pull-up", "down"):
        with pytest.raises(PolicyError, match="async_job=True is only supported"):
            check_stack_apply(host, "app", sync_only, confirm=True, async_job=True)

    assert check_stack_sync(host, "app", build=True, async_job=True) == "https://github.com/org/app.git"
    with pytest.raises(PolicyError, match="async_job=True requires build=True"):
        check_stack_sync(host, "app", build=False, async_job=True)
