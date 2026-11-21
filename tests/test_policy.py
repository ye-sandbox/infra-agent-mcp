import pytest

from infra_agent_mcp.policy import (
    HostConfig,
    PolicyError,
    check_stack_apply,
    redact_secrets,
    validate_identifier,
)


def test_validate_identifier_rejects_shell_injection() -> None:
    assert validate_identifier("whatsapp-api") == "whatsapp-api"
    for bad in ("foo;rm -rf /", "../etc", "a && b", "$(whoami)", "a/b"):
        with pytest.raises(PolicyError):
            validate_identifier(bad)


def test_sensitive_host_blocks_all_stack_mutations() -> None:
    host = HostConfig(name="vault", ssh_host="vps-02", tier="sensitive", allowed_stacks=("vw",))
    with pytest.raises(PolicyError, match="sensitive"):
        check_stack_apply(host, "vw", "restart", confirm=True)


def test_critical_host_requires_explicit_confirm() -> None:
    host = HostConfig(name="core", ssh_host="core-infra", tier="critical", allowed_stacks=("grafana",))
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
