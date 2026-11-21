"""FastMCP server exposing typed, least-privilege infrastructure tools over SSH ForceCommand."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Literal

from mcp.server.fastmcp import FastMCP

from infra_agent_mcp.policy import (
    HostConfig,
    PolicyError,
    check_stack_apply,
    load_hosts,
    redact_secrets,
    validate_identifier,
)

mcp = FastMCP("infra-agent-mcp")

_DEFAULT_CONFIG = Path(os.environ.get("INFRA_AGENT_HOSTS", "hosts.yaml"))


def _get_host(host_name: str) -> HostConfig:
    hosts = load_hosts(_DEFAULT_CONFIG)
    if host_name not in hosts:
        raise PolicyError(f"Unknown host '{host_name}'. Configured: {', '.join(sorted(hosts))}")
    return hosts[host_name]


def _run_remote(host: HostConfig, remote_cmd: str) -> str:
    cmd = [
        "ssh",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "BatchMode=yes",
        host.ssh_host,
        remote_cmd,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
    combined = proc.stdout
    if proc.stderr:
        combined = f"{combined}\n[stderr]\n{proc.stderr}".strip()
    if proc.returncode != 0:
        raise RuntimeError(f"Remote command failed (exit {proc.returncode}): {redact_secrets(combined)}")
    return redact_secrets(combined)


@mcp.tool()
def list_hosts() -> list[dict[str, object]]:
    """List configured infrastructure hosts and their permission tiers."""
    hosts = load_hosts(_DEFAULT_CONFIG)
    return [
        {
            "name": h.name,
            "tier": h.tier,
            "allowed_stacks": list(h.allowed_stacks),
            "allowed_units": list(h.allowed_units),
        }
        for h in hosts.values()
    ]


@mcp.tool()
def host_vitals(host: str) -> str:
    """Check uptime, RAM, and disk usage on a host."""
    return _run_remote(_get_host(host), "vitals")


@mcp.tool()
def service_triage(host: str) -> str:
    """List failing/unhealthy Docker containers, running containers, and failed systemd units."""
    return _run_remote(_get_host(host), "triage")


@mcp.tool()
def service_logs(
    host: str,
    target: str,
    source: Literal["docker", "journal"] = "docker",
    lines: int = 50,
) -> str:
    """Fetch bounded, secret-redacted logs from a Docker container or systemd unit."""
    cfg = _get_host(host)
    validate_identifier(target, "target")
    bounded = max(1, min(lines, 500))
    if source == "journal":
        if cfg.allowed_units and target not in cfg.allowed_units:
            raise PolicyError(f"Unit '{target}' not in allowed_units for host '{cfg.name}'.")
        return _run_remote(cfg, f"journal {target} {bounded}")
    return _run_remote(cfg, f"docker-logs {target} {bounded}")


@mcp.tool()
def stack_plan(host: str, stack: str) -> str:
    """Validate Docker Compose config and inspect git/container state without mutating."""
    cfg = _get_host(host)
    validate_identifier(stack, "stack")
    if stack not in cfg.allowed_stacks:
        raise PolicyError(f"Stack '{stack}' is not in allowed_stacks for host '{cfg.name}'.")
    return _run_remote(cfg, f"stack-plan {stack}")


@mcp.tool()
def stack_apply(
    host: str,
    stack: str,
    action: Literal["pull", "up", "restart"],
    confirm: bool = False,
) -> str:
    """Apply a scoped Docker Compose action (pull, up, restart) according to host tier policy."""
    cfg = _get_host(host)
    check_stack_apply(cfg, stack, action, confirm)
    return _run_remote(cfg, f"stack-apply {stack} {action}")


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
