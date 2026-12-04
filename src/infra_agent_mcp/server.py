"""FastMCP server exposing typed, least-privilege infrastructure tools over SSH ForceCommand."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Literal
from urllib.parse import unquote

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from infra_agent_mcp.policy import (
    HostConfig,
    PolicyError,
    check_docker_prune,
    check_pve_guest_action,
    check_pve_notes_set,
    check_pve_snapshot_action,
    check_self_update,
    check_stack_apply,
    check_stack_bootstrap,
    check_unit_restart,
    load_hosts,
    redact_secrets,
    validate_identifier,
    validate_vmid,
)

INSTRUCTIONS = """\
Infrastructure tools over restricted SSH. Recommended flow:
1. list_hosts: discover hosts, tiers, and the stacks/units each one allows.
2. host_vitals / service_triage: diagnose CPU, RAM, disk, failing containers and units.
3. unit_status / service_logs / stack_logs: inspect logs (output is secret-redacted and truncated).
4. stack_updates / stack_plan: batch drift/update checks or compose config validation.
5. stack_apply / unit_restart / docker_prune: mutate only when needed.

Tiers:
- operational: stack_apply, unit_restart and docker_prune allowed on allowlisted stacks/units.
- critical: same, but mutations require confirm=True (only after stack_plan / logs review).
- sensitive: read-only; all mutations are refused.
Errors list the valid options; correct the call instead of retrying unchanged.
"""

mcp = FastMCP("infra-agent-mcp", instructions=INSTRUCTIONS)

_READ = ToolAnnotations(readOnlyHint=True)
_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False)

_DEFAULT_CONFIG = Path(os.environ.get("INFRA_AGENT_HOSTS", "hosts.yaml"))
_SSH_TIMEOUT_S = 60
_SSH_BUILD_TIMEOUT_S = 180
_BUILD_STACK_ACTIONS = ("build", "up-build", "deploy")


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


async def _run_remote(
    host: HostConfig,
    remote_cmd: str,
    keep_tail: bool = False,
    stdin_data: str | None = None,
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
    try:
        comm = (
            proc.communicate(stdin_data.encode("utf-8"))
            if stdin_data is not None
            else proc.communicate()
        )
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


def _require_stack(cfg: HostConfig, stack: str) -> None:
    validate_identifier(stack, "stack")
    if stack not in cfg.allowed_stacks:
        allowed = ", ".join(cfg.allowed_stacks) or "none configured"
        raise PolicyError(
            f"Stack '{stack}' is not in allowed_stacks for host '{cfg.name}' (allowed: {allowed})."
        )


@mcp.tool(annotations=_READ)
async def list_hosts() -> list[dict[str, object]]:
    """List configured infrastructure hosts, their permission tiers and allowlists."""
    hosts = load_hosts(_DEFAULT_CONFIG)
    return [
        {
            "name": h.name,
            "tier": h.tier,
            "allowed_stacks": list(h.allowed_stacks),
            "allowed_units": list(h.allowed_units),
            "allowed_containers": list(h.allowed_containers),
            "containers_scope": "allowlist" if h.allowed_containers else "any",
            "restart_units": list(h.restart_units),
            "allowed_vmids": list(h.allowed_vmids),
            "allowed_stack_roots": list(h.allowed_stack_roots),
            "role": h.role,
            "tags": list(h.tags),
        }
        for h in hosts.values()
    ]


@mcp.tool(annotations=_READ)
async def host_vitals(host: str) -> str:
    """Check uptime, CPU count, RAM, disk and Docker disk usage on a host."""
    return await _run_remote(_get_host(host), "vitals")


@mcp.tool(annotations=_READ)
async def service_triage(host: str, verbose: bool = False) -> str:
    """Triage a host: failing Docker containers (if installed), failed units/timers, recent OOM kills.

    By default summarizes running containers as a count to save tokens; pass verbose=True to list them.
    """
    cmd = "triage verbose" if verbose else "triage"
    return await _run_remote(_get_host(host), cmd)


@mcp.tool(annotations=_READ)
async def pve_status(host: str) -> str:
    """Proxmox VE overview: VMs (`qm list`), LXC (`pct list`), storage (`pvesm status`), ZFS health."""
    return await _run_remote(_get_host(host), "pve-status")


@mcp.tool(annotations=_READ)
async def pve_template_list(host: str, storage: str = "") -> str:
    """List Proxmox VM templates (`qm`) and ISO/cloud-image/template storage contents (`pvesm`)."""
    cfg = _get_host(host)
    if storage:
        validate_identifier(storage, "storage")
        return await _run_remote(cfg, f"pve-template-list {storage}")
    return await _run_remote(cfg, "pve-template-list")


@mcp.tool(annotations=_READ)
async def pve_snapshot_list(host: str, vmid: int) -> str:
    """List Proxmox snapshots (`qm/pct listsnapshot`) for a VM or LXC container."""
    cfg = _get_host(host)
    validate_vmid(vmid)
    return await _run_remote(cfg, f"pve-snapshot-list {vmid}")


@mcp.tool(annotations=_READ)
async def pve_notes_get(host: str, vmid: int) -> str:
    """Read Proxmox guest notes (`description` from `qm/pct config`), URL-decoded and redacted."""
    cfg = _get_host(host)
    validate_vmid(vmid)
    raw = await _run_remote(cfg, f"pve-notes-get {vmid}")
    # INVARIANT: Proxmox stores description percent-encoded (e.g. %0A, %3D);
    # decode before redacting so encoded key=value secrets are still masked.
    return _truncate(redact_secrets(unquote(raw.rstrip("\r\n"))))


@mcp.tool(annotations=_READ)
async def host_network(host: str, include_firewall: bool = False) -> str:
    """Network exposure overview: listening sockets (`ss -tulpn`), ufw and fail2ban status.

    Pass include_firewall=True to also dump `nft list ruleset` and `iptables -S` (capped at 200 lines).
    """
    cmd = "network-status firewall" if include_firewall else "network-status"
    return await _run_remote(_get_host(host), cmd)


@mcp.tool(annotations=_READ)
async def service_logs(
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
        if target not in cfg.allowed_units:
            allowed = ", ".join(cfg.allowed_units) or "none configured"
            raise PolicyError(
                f"Unit '{target}' not in allowed_units for host '{cfg.name}' (allowed: {allowed})."
            )
        return await _run_remote(cfg, f"journal {target} {bounded}", keep_tail=True)
    if cfg.allowed_containers and target not in cfg.allowed_containers:
        raise PolicyError(
            f"Container '{target}' not in allowed_containers for host '{cfg.name}' "
            f"(allowed: {', '.join(cfg.allowed_containers)})."
        )
    return await _run_remote(cfg, f"docker-logs {target} {bounded}", keep_tail=True)


@mcp.tool(annotations=_READ)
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


@mcp.tool(annotations=_READ)
async def stack_logs(host: str, stack: str, lines: int = 100) -> str:
    """Fetch recent, secret-redacted `docker compose logs` for an allowlisted stack."""
    cfg = _get_host(host)
    _require_stack(cfg, stack)
    bounded = max(1, min(lines, 500))
    return await _run_remote(cfg, f"stack-logs {stack} {bounded}", keep_tail=True)


@mcp.tool(annotations=_READ)
async def stack_plan(host: str, stack: str) -> str:
    """Validate Docker Compose config and inspect git/container state without mutating."""
    cfg = _get_host(host)
    _require_stack(cfg, stack)
    return await _run_remote(cfg, f"stack-plan {stack}")


@mcp.tool(annotations=_READ)
async def stack_updates(host: str, check_registry: bool = False) -> str:
    """Check batch git/image drift and container sync across all allowlisted stacks on a host.

    Returns a compact TSV table (STACK, RUNNING, GIT, IMAGE, STATUS).
    - check_registry=False (default, 60s timeout): offline image comparison + git ls-remote.
    - check_registry=True (180s timeout): also runs `docker compose pull --dry-run` per stack.
    """
    cfg = _get_host(host)
    if not cfg.allowed_stacks:
        raise PolicyError(f"No allowed_stacks configured for host '{cfg.name}'.")
    for stack in cfg.allowed_stacks:
        validate_identifier(stack, "stack")
    mode = "registry" if check_registry else "offline"
    timeout_s = _SSH_BUILD_TIMEOUT_S if check_registry else _SSH_TIMEOUT_S
    return await _run_remote(
        cfg,
        f"stack-updates {mode} {' '.join(cfg.allowed_stacks)}",
        timeout_s=timeout_s,
    )


@mcp.tool(annotations=_WRITE)
async def stack_apply(
    host: str,
    stack: str,
    action: Literal["pull", "up", "restart", "pull-up", "build", "up-build", "deploy", "down"],
    confirm: bool = False,
) -> str:
    """Apply a scoped Docker Compose action according to host tier policy.

    Actions:
    - pull / up / restart / pull-up: standard lifecycle (pull-up = config --quiet -> pull -> up -d).
    - build / up-build: build images locally (up-build = config --quiet -> up -d --build -> ps).
    - deploy: git pull --ff-only -> config --quiet -> up -d --build -> ps (180s timeout).
    - down: docker compose down without removing volumes; always requires confirm=True.
    """
    cfg = _get_host(host)
    check_stack_apply(cfg, stack, action, confirm)
    timeout_s = _SSH_BUILD_TIMEOUT_S if action in _BUILD_STACK_ACTIONS else None
    return await _run_remote(cfg, f"stack-apply {stack} {action}", timeout_s=timeout_s)


@mcp.tool(annotations=_WRITE)
async def stack_bootstrap(
    host: str,
    root: str,
    stack: str,
    source: Literal["git", "compose"],
    repo_url: str = "",
    compose_yaml: str = "",
    confirm: bool = False,
) -> str:
    """Bootstrap a new Docker Compose stack under an allowlisted stack root and register it.

    - source="git": clones repo_url (matching allowed_repo_prefixes) into <root_dir>/<stack>.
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
    )
    if source == "git":
        return await _run_remote(
            cfg,
            f"stack-bootstrap {root} {stack} git {repo_url}",
            timeout_s=_SSH_BUILD_TIMEOUT_S,
        )
    return await _run_remote(
        cfg,
        f"stack-bootstrap {root} {stack} compose",
        stdin_data=compose_yaml,
        timeout_s=_SSH_BUILD_TIMEOUT_S,
    )


@mcp.tool(annotations=_WRITE)
async def docker_prune(host: str, confirm: bool = False) -> str:
    """Remove dangling images and build cache only (never volumes, networks or containers)."""
    cfg = _get_host(host)
    check_docker_prune(cfg, confirm)
    return await _run_remote(cfg, "docker-prune")


@mcp.tool(annotations=_WRITE)
async def unit_restart(host: str, unit: str, confirm: bool = False) -> str:
    """Restart an allowlisted systemd unit (restart_units); critical hosts require confirm=True."""
    cfg = _get_host(host)
    check_unit_restart(cfg, unit, confirm)
    return await _run_remote(cfg, f"unit-restart {unit}")


@mcp.tool(annotations=_WRITE)
async def pve_guest_action(
    host: str,
    vmid: int,
    action: Literal["start", "stop", "reboot"],
    confirm: bool = False,
) -> str:
    """Start, stop or reboot an allowlisted Proxmox guest (allowed_vmids); stop/reboot need confirm=True."""
    cfg = _get_host(host)
    check_pve_guest_action(cfg, vmid, action, confirm)
    return await _run_remote(cfg, f"pve-guest {vmid} {action}")


@mcp.tool(annotations=_WRITE)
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


@mcp.tool(annotations=_WRITE)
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


@mcp.tool(annotations=_WRITE)
async def self_update(host: str, confirm: bool = False) -> str:
    """Update remote infra-agent-ctl from the pinned GitHub raw URL (requires confirm=True)."""
    cfg = _get_host(host)
    check_self_update(cfg, confirm)
    return await _run_remote(cfg, "self-update")


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
