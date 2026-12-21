"""FastMCP server exposing typed, least-privilege infrastructure tools over SSH ForceCommand."""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import os
import re
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Literal, ParamSpec, TypeVar
from urllib.parse import unquote

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from infra_agent_mcp import openbao, ssh
from infra_agent_mcp.audit import (
    AuditStatus,
    record_audit_event,
    resolve_audit_log_path,
    summarize_audit,
)
from infra_agent_mcp.parsers import (
    TriageSummary,
    latest_recent_agent_snapshot,
    parse_pve_snapshots,
    parse_stack_updates_tsv,
    parse_triage_output,
)
from infra_agent_mcp.policy import (
    _DOCKER_AUTH_MAX_BYTES,
    _ENV_FILE_MAX_BYTES,
    _GIT_BUNDLE_MAX_BYTES,
    HostConfig,
    PolicyError,
    check_docker_prune,
    check_host_exec,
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
    check_stack_env_set,
    check_stack_env_target,
    check_stack_rollback,
    check_stack_sync,
    check_unit_restart,
    get_operation_mode,
    load_hosts,
    parse_pve_tags_output,
    redact_secrets,
    register_bootstrapped_stack,
    register_generated_host,
    validate_bao_secret_path,
    validate_identifier,
    validate_job_id,
    validate_log_grep,
    validate_services,
    validate_since,
    validate_vmid,
)
from infra_agent_mcp.ssh import (
    _BUILD_STACK_ACTIONS as _BUILD_STACK_ACTIONS,
)
from infra_agent_mcp.ssh import (
    _CRED_HELPER_RE as _CRED_HELPER_RE,
)
from infra_agent_mcp.ssh import (
    _CRED_TIMEOUT_S as _CRED_TIMEOUT_S,
)
from infra_agent_mcp.ssh import (
    _REGISTRY_AUTH_ERROR_RE as _REGISTRY_AUTH_ERROR_RE,
)
from infra_agent_mcp.ssh import (
    _SNAPSHOT_PVE_GUEST_ACTIONS as _SNAPSHOT_PVE_GUEST_ACTIONS,
)
from infra_agent_mcp.ssh import (
    _SNAPSHOT_STACK_ACTIONS as _SNAPSHOT_STACK_ACTIONS,
)
from infra_agent_mcp.ssh import (
    _SSH_BUILD_TIMEOUT_S as _SSH_BUILD_TIMEOUT_S,
)
from infra_agent_mcp.ssh import (
    _SSH_TIMEOUT_S as _SSH_TIMEOUT_S,
)
from infra_agent_mcp.ssh import (
    _VERIFY_STACK_ACTIONS as _VERIFY_STACK_ACTIONS,
)
from infra_agent_mcp.ssh import (
    truncate_output as _truncate,
)

INSTRUCTIONS = """\
Infrastructure tools over restricted SSH. Recommended flow:
1. list_hosts: discover hosts, tiers, and the stacks/units each one allows.
2. fleet_triage / host_vitals / service_triage: diagnose CPU, RAM, disk, failing containers and units.
3. unit_status / service_logs / stack_logs: inspect logs (optional since/errors_only/grep filters).
4. fleet_updates / stack_updates / stack_plan: batch drift/update checks or compose config validation.
5. stack_sync / stack_apply / unit_restart / docker_prune: mutate only when needed.
   In multi-service Compose stacks, inspect `git diff --stat` and ALWAYS pass `services=["svc1", ...]`
   to `stack_apply`, `stack_sync`, or `stack_deploy_app` when only specific services changed so
   unrelated services are not rebuilt or restarted; omit `services` when shared configs changed or
   the whole stack needs updating.
   For heavy/multi-minute Docker builds (e.g., Chromium, Playwright, large frontend/Rust builds),
   pass `async_job=True` to `stack_sync` / `stack_apply` and poll progress with `stack_job_status`
   instead of hitting the MCP timeout or polling via `host_exec`.

Tiers:
- operational: stack_apply, unit_restart and docker_prune allowed on allowlisted stacks/units.
- critical: same, but mutations require confirm=True (only after stack_plan / logs review).
- sensitive: read-only; all mutations are refused.
Global mode (INFRA_AGENT_MODE): observer (read-only), supervised (always confirm=True),
standard (default), autonomous (auto-registers bootstrapped stacks).
When confirm=True is required, PolicyError includes a structured `CHANGE_REQUEST: {...}` JSON payload.
Errors list the valid options; correct the call instead of retrying unchanged.

Proxmox tags (flat lowercase, `;`-separated on PVE, max 12 tags / 40 chars each):
- 4 axes: tier (operational|critical|sensitive), management (tofu|manual|template),
  runtime (docker|lxc|windows|linux|db|profile-*), workload (1-2 names like gateway, apps, monitoring);
  optional flags only when notable (lab, dev, gpu, ephemeral, deprecated, backup-skip).
- Keep IPs, ports, stacks, versions, dates, free text, and secrets in pve_notes_set, never tags.
- Read current tags via pve_status / pve_tags_get first; default pve_tags_set to mode="merge".
- Guests tagged 'tofu' are managed by iac/proxmox/ (not ignore_changes) and require confirm=True.
"""

mcp = FastMCP("infra-agent-mcp", instructions=INSTRUCTIONS)

_READ = ToolAnnotations(readOnlyHint=True)
_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False)

_P = ParamSpec("_P")
_R = TypeVar("_R")


def _audited_tool(
    annotations: ToolAnnotations,
) -> Callable[[Callable[_P, Awaitable[_R]]], Callable[_P, Awaitable[_R]]]:
    """Register an async MCP tool and record metadata-only audit events."""

    def decorator(fn: Callable[_P, Awaitable[_R]]) -> Callable[_P, Awaitable[_R]]:
        sig = inspect.signature(fn)

        @functools.wraps(fn)
        async def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            raw_host = bound.arguments.get("host")
            raw_hosts = bound.arguments.get("hosts")
            if isinstance(raw_host, str) and raw_host:
                host_name = raw_host
            elif isinstance(raw_hosts, (list, tuple)) and raw_hosts:
                host_name = ",".join(str(h) for h in raw_hosts)
            elif "hosts" in bound.arguments:
                host_name = "fleet"
            else:
                host_name = "-"
            start = time.monotonic()
            status: AuditStatus = "ok"
            output_chars = 0
            try:
                result = await fn(*args, **kwargs)
                output_chars = (
                    len(result)
                    if isinstance(result, str)
                    else len(json.dumps(result, default=str))
                )
                return result
            except PolicyError:
                status = "denied"
                raise
            except Exception:
                status = "error"
                raise
            finally:
                duration_ms = int((time.monotonic() - start) * 1000)
                record_audit_event(
                    resolve_audit_log_path(_DEFAULT_CONFIG),
                    tool=fn.__name__,
                    host=host_name,
                    status=status,
                    duration_ms=duration_ms,
                    output_chars=output_chars,
                )

        mcp.tool(annotations=annotations)(wrapper)
        return wrapper

    return decorator

_DEFAULT_CONFIG = Path(os.environ.get("INFRA_AGENT_HOSTS", "hosts.yaml"))
_PROFILES_DIR = Path(__file__).resolve().parent.parent.parent / "profiles"
_encode_basic_auth = ssh.encode_basic_auth
_max_output_chars = ssh.max_output_chars


async def _run_local_cred_cmd(
    cmd: list[str],
    *,
    stdin_text: str | None = None,
    extra_env: dict[str, str] | None = None,
) -> str | None:
    return await ssh.run_local_cred_cmd(
        cmd,
        stdin_text=stdin_text,
        extra_env=extra_env,
        timeout_s=_CRED_TIMEOUT_S,
    )


async def _query_docker_credential_helper(helper: str, registry: str) -> tuple[str, str] | None:
    return await ssh.query_docker_credential_helper(
        helper, registry, cred_cmd_fn=_run_local_cred_cmd
    )


async def _load_docker_config_auths() -> dict[str, dict[str, str]]:
    return await ssh.load_docker_config_auths(cred_cmd_fn=_run_local_cred_cmd)


async def _resolve_workstation_registry_auth() -> str | None:
    return await ssh.resolve_workstation_registry_auth(
        cred_cmd_fn=_run_local_cred_cmd,
        max_bytes=_DOCKER_AUTH_MAX_BYTES,
    )


def _get_host(host_name: str) -> HostConfig:
    hosts = load_hosts(_DEFAULT_CONFIG)
    if host_name not in hosts:
        raise PolicyError(
            f"Unknown host '{host_name}'. Configured: {', '.join(sorted(hosts))}"
        )
    return hosts[host_name]


async def _require_recent_agent_snapshot(
    pve_cfg: HostConfig,
    vmid: int,
    max_age_hours: float,
    action_label: str,
) -> None:
    """Enforce recent `agent-*` snapshot only when INFRA_AGENT_REQUIRE_SNAPSHOT=1 or supervised."""
    if (
        os.environ.get("INFRA_AGENT_REQUIRE_SNAPSHOT", "").strip() != "1"
        and get_operation_mode() != "supervised"
    ):
        return
    raw = await _run_remote(pve_cfg, f"pve-snapshot-list {vmid}")
    snapshots = parse_pve_snapshots(raw)
    recent = latest_recent_agent_snapshot(
        snapshots,
        max_age_hours=max_age_hours,
        tz_name=pve_cfg.timezone,
    )
    if recent is None:
        raise PolicyError(
            f"{action_label} requires a recent 'agent-*' snapshot on PVE host '{pve_cfg.name}' "
            f"VMID {vmid} (within {max_age_hours:g}h). Create one first via "
            f"pve_snapshot_action(host='{pve_cfg.name}', vmid={vmid}, action='create', "
            "name='agent-pre-mutate')."
        )


def _resolve_guest_snapshot_max_age(
    pve_host_name: str,
    vmid: int,
    default_hours: float,
) -> float:
    """Use a matching guest host's snapshot_max_age_hours if configured, else PVE host default."""
    for h in load_hosts(_DEFAULT_CONFIG).values():
        if h.pve_host == pve_host_name and h.pve_vmid == vmid:
            return h.snapshot_max_age_hours
    return default_hours


def _resolve_target_hosts(hosts_arg: list[str] | None) -> list[HostConfig]:
    """Resolve and validate an optional list of host aliases against hosts.yaml."""
    all_hosts = load_hosts(_DEFAULT_CONFIG)
    if not all_hosts:
        raise PolicyError("No hosts configured.")
    if not hosts_arg:
        return list(all_hosts.values())
    selected: list[HostConfig] = []
    for name in dict.fromkeys(hosts_arg):
        if name not in all_hosts:
            raise PolicyError(
                f"Unknown host '{name}'. Configured: {', '.join(sorted(all_hosts))}"
            )
        selected.append(all_hosts[name])
    return selected


async def _run_remote(
    host: HostConfig,
    remote_cmd: str,
    keep_tail: bool = False,
    stdin_data: str | bytes | None = None,
    timeout_s: float | None = None,
) -> str:
    effective_timeout = _SSH_TIMEOUT_S if timeout_s is None else timeout_s
    return await ssh.run_remote(
        host,
        remote_cmd,
        keep_tail=keep_tail,
        stdin_data=stdin_data,
        timeout_s=effective_timeout,
    )


async def _run_local_git(*args: str, timeout_s: float | None = None) -> str:
    effective_timeout = _SSH_BUILD_TIMEOUT_S if timeout_s is None else timeout_s
    return await ssh.run_local_git(*args, timeout_s=effective_timeout)


async def _create_local_git_bundle(repo_url: str, branch: str = "main") -> bytes:
    return await ssh.create_local_git_bundle(
        repo_url,
        branch=branch,
        timeout_s=_SSH_BUILD_TIMEOUT_S,
        max_bytes=_GIT_BUNDLE_MAX_BYTES,
    )


async def _local_git_ls_remote(repo_url: str, ref: str = "HEAD") -> str | None:
    return await ssh.local_git_ls_remote(repo_url, ref=ref, timeout_s=_SSH_TIMEOUT_S)


async def _resolve_no_auth_git_updates(cfg: HostConfig, tsv: str) -> str:
    return await ssh.resolve_no_auth_git_updates(cfg, tsv, ls_remote_fn=_local_git_ls_remote)


def _require_stack(cfg: HostConfig, stack: str) -> None:
    validate_identifier(stack, "stack")
    if cfg.allowed_stacks and stack not in cfg.allowed_stacks:
        allowed = ", ".join(cfg.allowed_stacks)
        raise PolicyError(
            f"Stack '{stack}' is not in allowed_stacks for host '{cfg.name}' (allowed: {allowed})."
        )


def _serialize_host_summary(h: HostConfig, mode: str) -> dict[str, object]:
    """Return a sanitized host inventory summary without SSH targets or credentials."""
    return {
        "name": h.name,
        "tier": h.tier,
        "operation_mode": mode,
        "allowed_stacks": list(h.allowed_stacks),
        "allowed_units": list(h.allowed_units),
        "allowed_containers": list(h.allowed_containers),
        "containers_scope": "allowlist" if h.allowed_containers else "any",
        "restart_units": list(h.restart_units),
        "allowed_vmids": list(h.allowed_vmids),
        "allowed_stack_roots": list(h.allowed_stack_roots),
        "allowed_repo_prefixes": list(h.allowed_repo_prefixes),
        "stack_repos": dict(h.stack_repos),
        "role": h.role,
        "tags": list(h.tags),
    }


@_audited_tool(annotations=_READ)
async def list_hosts() -> list[dict[str, object]]:
    """List configured infrastructure hosts, their permission tiers, operation mode and allowlists."""
    mode = get_operation_mode()
    hosts = load_hosts(_DEFAULT_CONFIG)
    return [_serialize_host_summary(h, mode) for h in hosts.values()]


@_audited_tool(annotations=_READ)
async def host_vitals(host: str) -> str:
    """Check uptime, CPU count, RAM, disk and Docker disk usage on a host."""
    return await _run_remote(_get_host(host), "vitals")


@_audited_tool(annotations=_READ)
async def os_updates(host: str) -> str:
    """Check pending apt upgrades, reboot-required status, and needrestart summary (read-only)."""
    return await _run_remote(_get_host(host), "os-updates")


def _triage_cmd(verbose: bool, with_logs: bool) -> str:
    parts = ["triage"]
    if verbose:
        parts.append("verbose")
    if with_logs:
        parts.append("with-logs")
    return " ".join(parts)


@_audited_tool(annotations=_READ)
async def service_triage(host: str, verbose: bool = False, with_logs: bool = False) -> str:
    """Triage a host: failing Docker containers (if installed), failed units/timers, recent OOM kills.

    By default summarizes running containers as a count to save tokens; pass verbose=True to list
    them, and with_logs=True to include filtered error log tails for degraded containers/units.
    """
    return await _run_remote(_get_host(host), _triage_cmd(verbose, with_logs))


def _format_triage_issues(host_name: str, summary: TriageSummary, verbose: bool) -> list[str]:
    """Format only non-empty failure sections (plus running list if verbose=True) for a host."""
    blocks: list[str] = []
    sections = (
        ("failed_containers", summary.failed_containers),
        ("unhealthy_containers", summary.unhealthy_containers),
        ("failed_units", summary.failed_units),
        ("failed_timers", summary.failed_timers),
        ("oom_kills_24h", summary.oom_kills),
        ("degraded_logs", summary.degraded_logs),
    )
    for label, lines in sections:
        if lines:
            blocks.append(f"[{label}]")
            blocks.extend(lines)
    if verbose and summary.running_lines:
        blocks.append("[running_containers]")
        blocks.extend(summary.running_lines)
    if not blocks:
        return []
    return [f"=== {host_name} ===", *blocks]


@_audited_tool(annotations=_READ)
async def fleet_triage(
    hosts: list[str] | None = None,
    verbose: bool = False,
    with_logs: bool = False,
) -> str:
    """Triage all configured hosts (or a selected subset) in parallel as a compact TSV + issue details.

    Healthy hosts produce only one TSV row (omitting verbose systemctl/OOM boilerplate) to save tokens.
    Pass with_logs=True to include filtered error log tails for degraded containers/units in one call.
    """
    targets = _resolve_target_hosts(hosts)
    cmd = _triage_cmd(verbose, with_logs)
    results = await asyncio.gather(
        *(_run_remote(cfg, cmd) for cfg in targets),
        return_exceptions=True,
    )

    rows = ["HOST\tTIER\tFAILED_CT\tUNHEALTHY\tRUNNING\tFAILED_UNITS\tFAILED_TIMERS\tOOM_24H\tSTATUS"]
    details: list[str] = []
    for cfg, res in zip(targets, results, strict=True):
        if isinstance(res, BaseException):
            err = " ".join(redact_secrets(str(res)).splitlines())[:240]
            rows.append(f"{cfg.name}\t{cfg.tier}\t-\t-\t-\t-\t-\t-\terror")
            details.extend([f"=== {cfg.name} (error) ===", err])
            continue
        summary = parse_triage_output(res)
        status = "ok" if summary.is_healthy else "degraded"
        rows.append(
            f"{cfg.name}\t{cfg.tier}\t{len(summary.failed_containers)}\t"
            f"{len(summary.unhealthy_containers)}\t{summary.running_count}\t"
            f"{len(summary.failed_units)}\t{len(summary.failed_timers)}\t"
            f"{len(summary.oom_kills)}\t{status}"
        )
        details.extend(_format_triage_issues(cfg.name, summary, verbose))

    output = "\n".join(rows)
    if details:
        output = f"{output}\n\n" + "\n".join(details)
    return _truncate(redact_secrets(output))


@_audited_tool(annotations=_READ)
async def pve_status(host: str) -> str:
    """Proxmox VE overview: VMs (`qm list`), LXC (`pct list`), storage (`pvesm status`), ZFS health."""
    return await _run_remote(_get_host(host), "pve-status")


@_audited_tool(annotations=_READ)
async def pve_template_list(host: str, storage: str = "") -> str:
    """List Proxmox VM templates (`qm`) and ISO/cloud-image/template storage contents (`pvesm`)."""
    cfg = _get_host(host)
    if storage:
        validate_identifier(storage, "storage")
        return await _run_remote(cfg, f"pve-template-list {storage}")
    return await _run_remote(cfg, "pve-template-list")


@_audited_tool(annotations=_READ)
async def pve_snapshot_list(host: str, vmid: int) -> str:
    """List Proxmox snapshots (`qm/pct listsnapshot`) for a VM or LXC container."""
    cfg = _get_host(host)
    validate_vmid(vmid)
    return await _run_remote(cfg, f"pve-snapshot-list {vmid}")


@_audited_tool(annotations=_READ)
async def pve_notes_get(host: str, vmid: int) -> str:
    """Read Proxmox guest notes (`description` from `qm/pct config`), URL-decoded and redacted."""
    cfg = _get_host(host)
    validate_vmid(vmid)
    raw = await _run_remote(cfg, f"pve-notes-get {vmid}")
    # INVARIANT: Proxmox stores description percent-encoded (e.g. %0A, %3D);
    # decode before redacting so encoded key=value secrets are still masked.
    return _truncate(redact_secrets(unquote(raw.rstrip("\r\n"))))


@_audited_tool(annotations=_READ)
async def pve_tags_get(host: str, vmid: int) -> str:
    """Read Proxmox guest tags (`tags` line from `qm/pct config`, `;`-separated flat lowercase)."""
    cfg = _get_host(host)
    validate_vmid(vmid)
    raw = await _run_remote(cfg, f"pve-tags-get {vmid}")
    return _truncate(redact_secrets(raw.strip()))


@_audited_tool(annotations=_READ)
async def host_network(host: str, include_firewall: bool = False) -> str:
    """Network exposure overview: listening sockets (`ss -tulpn`), ufw and fail2ban status.

    Pass include_firewall=True to also dump `nft list ruleset` and `iptables -S` (capped at 200 lines).
    """
    cmd = "network-status firewall" if include_firewall else "network-status"
    return await _run_remote(_get_host(host), cmd)


def _format_log_cmd(base_cmd: str, since: str, errors_only: bool, grep: str) -> str:
    """Validate and append optional remote log filter tokens onto a base log command."""
    parts = [base_cmd]
    clean_since = validate_since(since)
    clean_grep = validate_log_grep(grep)
    if clean_since:
        parts.append(f"since={clean_since}")
    if errors_only:
        parts.append("errors=1")
    if clean_grep:
        parts.append(f"grep={clean_grep}")
    return " ".join(parts)


@_audited_tool(annotations=_READ)
async def service_logs(
    host: str,
    target: str,
    source: Literal["docker", "journal"] = "docker",
    lines: int = 50,
    since: str = "",
    errors_only: bool = False,
    grep: str = "",
) -> str:
    """Fetch bounded, secret-redacted logs from a Docker container or systemd unit.

    Optional filters reduce token usage before returning output:
    - since: relative duration like '15m', '1h', '24h', '7d'
    - errors_only: keep only error/warn/panic/exception/oom lines
    - grep: case-insensitive fixed-string token (e.g. '502', 'timeout', '/api')
    """
    cfg = _get_host(host)
    validate_identifier(target, "target")
    bounded = max(1, min(lines, 500))
    if source == "journal":
        if cfg.allowed_units and target not in cfg.allowed_units:
            allowed = ", ".join(cfg.allowed_units)
            raise PolicyError(
                f"Unit '{target}' not in allowed_units for host '{cfg.name}' (allowed: {allowed})."
            )
        cmd = _format_log_cmd(f"journal {target} {bounded}", since, errors_only, grep)
        return await _run_remote(cfg, cmd, keep_tail=True)
    if cfg.allowed_containers and target not in cfg.allowed_containers:
        raise PolicyError(
            f"Container '{target}' not in allowed_containers for host '{cfg.name}' "
            f"(allowed: {', '.join(cfg.allowed_containers)})."
        )
    cmd = _format_log_cmd(f"docker-logs {target} {bounded}", since, errors_only, grep)
    return await _run_remote(cfg, cmd, keep_tail=True)


@_audited_tool(annotations=_READ)
async def unit_status(host: str, unit: str) -> str:
    """Show `systemctl status` (state, PID, memory, last exit) for an allowlisted systemd unit."""
    cfg = _get_host(host)
    validate_identifier(unit, "unit")
    if cfg.allowed_units and unit not in cfg.allowed_units:
        allowed = ", ".join(cfg.allowed_units)
        raise PolicyError(
            f"Unit '{unit}' not in allowed_units for host '{cfg.name}' (allowed: {allowed})."
        )
    return await _run_remote(cfg, f"unit-status {unit}")


@_audited_tool(annotations=_READ)
async def stack_logs(
    host: str,
    stack: str,
    lines: int = 100,
    since: str = "",
    errors_only: bool = False,
    grep: str = "",
) -> str:
    """Fetch recent, secret-redacted `docker compose logs` for an allowlisted stack.

    Optional filters (since, errors_only, grep) filter remotely to minimize token usage.
    """
    cfg = _get_host(host)
    _require_stack(cfg, stack)
    bounded = max(1, min(lines, 500))
    cmd = _format_log_cmd(f"stack-logs {stack} {bounded}", since, errors_only, grep)
    return await _run_remote(cfg, cmd, keep_tail=True)


@_audited_tool(annotations=_READ)
async def stack_discover(host: str) -> str:
    """Discover Docker Compose stacks on a host (stacks.conf, docker compose ls, and roots.conf)."""
    return await _run_remote(_get_host(host), "stack-discover")


@_audited_tool(annotations=_READ)
async def stack_plan(host: str, stack: str) -> str:
    """Validate Docker Compose config and inspect git/container state without mutating."""
    cfg = _get_host(host)
    _require_stack(cfg, stack)
    return await _run_remote(cfg, f"stack-plan {stack}")


async def _run_stack_updates_for_host(cfg: HostConfig, check_registry: bool) -> str:
    """Execute stack-updates (plus local no-auth resolution) for one host."""
    for stack in cfg.allowed_stacks:
        validate_identifier(stack, "stack")
    mode = "registry" if check_registry else "offline"
    timeout_s = _SSH_BUILD_TIMEOUT_S if check_registry else _SSH_TIMEOUT_S
    remote_cmd = (
        f"stack-updates {mode} {' '.join(cfg.allowed_stacks)}"
        if cfg.allowed_stacks
        else f"stack-updates {mode}"
    )
    raw = await _run_remote(
        cfg,
        remote_cmd,
        timeout_s=timeout_s,
    )
    return await _resolve_no_auth_git_updates(cfg, raw)


@_audited_tool(annotations=_READ)
async def stack_updates(host: str, check_registry: bool = False) -> str:
    """Check batch git/image drift and container sync across stacks on a host.

    Returns a compact TSV table (STACK, RUNNING, GIT, IMAGE, STATUS).
    - check_registry=False (default, 60s timeout): offline image comparison + git ls-remote.
    - check_registry=True (180s timeout): also runs `docker compose pull --dry-run` per stack.
    """
    cfg = _get_host(host)
    return await _run_stack_updates_for_host(cfg, check_registry)


@_audited_tool(annotations=_READ)
async def fleet_updates(hosts: list[str] | None = None, check_registry: bool = False) -> str:
    """Check git/image drift and container sync across fleet hosts in parallel.

    Returns one consolidated TSV table (HOST, STACK, RUNNING, GIT, IMAGE, STATUS).
    """
    targets = _resolve_target_hosts(hosts)
    for cfg in targets:
        for stack in cfg.allowed_stacks:
            validate_identifier(stack, "stack")

    results = await asyncio.gather(
        *(_run_stack_updates_for_host(cfg, check_registry) for cfg in targets),
        return_exceptions=True,
    )
    by_host = dict(zip([cfg.name for cfg in targets], results, strict=True))

    lines = ["HOST\tSTACK\tRUNNING\tGIT\tIMAGE\tSTATUS"]
    for cfg in targets:
        res = by_host[cfg.name]
        if isinstance(res, BaseException):
            err = " ".join(redact_secrets(str(res)).splitlines())[:200]
            lines.append(f"{cfg.name}\t-\t-\t-\t-\terror: {err}")
            continue
        parsed_rows = parse_stack_updates_tsv(res)
        if not parsed_rows:
            lines.append(f"{cfg.name}\t-\t-\t-\t-\tempty")
            continue
        for row in parsed_rows:
            lines.append(
                f"{cfg.name}\t{row['stack']}\t{row['running']}\t"
                f"{row['git']}\t{row['image']}\t{row['status']}"
            )
    return _truncate(redact_secrets("\n".join(lines)))


def _parse_stack_updates_row(output: str, stack: str) -> tuple[int, int, str] | None:
    """Extract (running, total, status) for `stack` from `stack-updates` TSV output."""
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("STACK\t"):
            continue
        cols = line.split("\t")
        if len(cols) >= 5 and cols[0] == stack:
            if "/" not in cols[1]:
                return None
            r_str, t_str = cols[1].split("/", 1)
            try:
                return int(r_str), int(t_str), cols[4]
            except ValueError:
                return None
    return None


async def _verify_stack_rollout(cfg: HostConfig, stack: str) -> tuple[bool, str]:
    """Run a scoped post-rollout smoke check using `stack-updates` and `stack-plan`."""
    try:
        updates_out = await _run_remote(cfg, f"stack-updates offline {stack}")
    except RuntimeError as exc:
        return False, f"stack-updates failed: {exc}"

    row = _parse_stack_updates_row(updates_out, stack)
    if row is None:
        return False, f"stack-updates did not return a valid status row for '{stack}'"

    running, total, status_col = row
    if total == 0 or running < total or status_col == "degraded":
        return False, f"{running}/{total} containers running (status={status_col})"

    try:
        plan_out = await _run_remote(cfg, f"stack-plan {stack}")
    except RuntimeError as exc:
        return False, f"stack-plan failed: {exc}"

    if "(unhealthy)" in plan_out.lower() or re.search(
        r"\brestarting\b", plan_out, re.IGNORECASE
    ):
        return False, "stack-plan reported unhealthy or restarting container(s)"

    return True, f"{running}/{total} containers running, status={status_col}"


async def _finalize_verified_rollout(cfg: HostConfig, stack: str, rollout_out: str) -> str:
    """Verify a rollout and automatically trigger `stack-rollback` if the smoke check fails."""
    ok, detail = await _verify_stack_rollout(cfg, stack)
    if ok:
        return f"{rollout_out}\n\n[verify] OK: {detail}"

    try:
        rollback_out = await _run_remote(
            cfg, f"stack-rollback {stack}", timeout_s=_SSH_BUILD_TIMEOUT_S
        )
    except RuntimeError as rb_exc:
        raise RuntimeError(
            f"Post-rollout smoke check failed for stack '{stack}' on '{cfg.name}': {detail}.\n"
            f"AUTO-ROLLBACK: FAILED ({rb_exc})"
        ) from rb_exc

    raise RuntimeError(
        f"Post-rollout smoke check failed for stack '{stack}' on '{cfg.name}': {detail}.\n"
        f"AUTO-ROLLBACK: SUCCEEDED\n{rollback_out}"
    )


def _format_service_tokens(services: tuple[str, ...]) -> list[str]:
    """Format validated Compose service names as remote `service=<name>` tokens."""
    return [f"service={svc}" for svc in services]


@_audited_tool(annotations=_READ)
async def stack_job_status(host: str, job_id: str, lines: int = 80) -> str:
    """Check status and log tail of a detached async stack_apply/stack_sync build job."""
    cfg = _get_host(host)
    validate_job_id(job_id)
    bounded = max(1, min(lines, 500))
    return await _run_remote(cfg, f"stack-job-status {job_id} {bounded}", keep_tail=True)


@_audited_tool(annotations=_WRITE)
async def stack_apply(
    host: str,
    stack: str,
    action: Literal["pull", "up", "restart", "pull-up", "build", "up-build", "deploy", "down"],
    confirm: bool = False,
    verify: bool = False,
    services: list[str] | None = None,
    async_job: bool = False,
) -> str:
    """Apply a scoped Docker Compose action according to host tier policy.

    Actions:
    - pull / up / restart / pull-up: standard lifecycle (pull-up = config --quiet -> pull -> up -d).
    - build / up-build: build images locally (up-build = config --quiet -> build -> up -d --no-build -> ps).
    - deploy: git pull --ff-only -> config --quiet -> build -> up -d --no-build -> ps (180s timeout).
    - down: docker compose down without removing volumes; always requires confirm=True.
    `services`: optional list of Compose service names to target (not allowed with `down`).
    In multi-service stacks, inspect `git diff --stat` and pass ONLY the changed services to avoid
    unnecessary rebuilds/restarts; omit `services` to operate on the entire stack. Compose still
    ensures `depends_on` services run.
    `async_job`: when True (only for `build`, `up-build`, `deploy`; incompatible with `verify=True`),
    validates config/git synchronously, detaches the build/recreate job on the host, and returns a
    `JOB_ID` to monitor via `stack_job_status`. Use for heavy/multi-minute builds.
    When verify=True, runs a post-rollout smoke check (`stack-updates` + `stack-plan`) across the
    whole stack and automatically triggers `stack-rollback` on failure.
    """
    cfg = _get_host(host)
    clean_services = check_stack_apply(
        cfg, stack, action, confirm, services=services, async_job=async_job
    )
    if async_job and verify:
        raise PolicyError(
            "verify=True cannot be combined with async_job=True; "
            "poll stack_job_status until finished, then run stack_plan/stack_logs."
        )
    if verify and action not in _VERIFY_STACK_ACTIONS:
        allowed = ", ".join(_VERIFY_STACK_ACTIONS)
        raise PolicyError(
            f"verify=True is only supported for container-starting actions ({allowed}), "
            f"not '{action}'."
        )
    if action in _SNAPSHOT_STACK_ACTIONS and cfg.pve_host and cfg.pve_vmid is not None:
        pve_cfg = _get_host(cfg.pve_host)
        await _require_recent_agent_snapshot(
            pve_cfg,
            cfg.pve_vmid,
            cfg.snapshot_max_age_hours,
            f"stack_apply '{stack}' ({action})",
        )
    timeout_s = (
        _SSH_BUILD_TIMEOUT_S
        if (action in _BUILD_STACK_ACTIONS and not async_job)
        else None
    )
    auth_payload = (
        await _resolve_workstation_registry_auth()
        if action in ("pull", "pull-up")
        else None
    )
    cmd_parts = ["stack-apply", stack, action]
    if auth_payload is not None:
        cmd_parts.append("with-auth")
    if async_job:
        cmd_parts.append("async")
    cmd_parts.extend(_format_service_tokens(clean_services))
    remote_cmd = " ".join(cmd_parts)
    try:
        out = await _run_remote(
            cfg, remote_cmd, stdin_data=auth_payload, timeout_s=timeout_s
        )
    except RuntimeError as exc:
        if action in ("pull", "pull-up") and _REGISTRY_AUTH_ERROR_RE.search(str(exc)):
            unchanged = " Running containers were left untouched." if action == "pull-up" else ""
            raise RuntimeError(
                f"{exc}\nHint: Registry authentication failed while pulling images for stack "
                f"'{stack}' on '{cfg.name}'.{unchanged} Make the package public or update "
                "registry credentials on the host (e.g. `docker login` with `read:packages` "
                "for GHCR), then retry."
            ) from exc
        raise
    if verify:
        return await _finalize_verified_rollout(cfg, stack, out)
    return out


@_audited_tool(annotations=_WRITE)
async def stack_bootstrap(
    host: str,
    root: str,
    stack: str,
    source: Literal["git", "bundle", "compose"],
    repo_url: str = "",
    compose_yaml: str = "",
    confirm: bool = False,
    branch: str = "main",
) -> str:
    """Bootstrap a new Docker Compose stack under an allowlisted stack root and register it.

    - source="bundle": packages repo_url locally (using workstation credentials) into a git bundle
      (max 50 MiB) and pipes it over SSH stdin (no Git keys needed on the VM).
    - source="git": clones repo_url directly on the VM (matching allowed_repo_prefixes).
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
        branch=branch,
    )
    if source == "bundle":
        bundle_bytes = await _create_local_git_bundle(repo_url, branch=branch)
        out = await _run_remote(
            cfg,
            f"stack-bootstrap {root} {stack} bundle {repo_url}",
            stdin_data=bundle_bytes,
            timeout_s=_SSH_BUILD_TIMEOUT_S,
        )
    elif source == "git":
        out = await _run_remote(
            cfg,
            f"stack-bootstrap {root} {stack} git {repo_url}",
            timeout_s=_SSH_BUILD_TIMEOUT_S,
        )
    else:
        out = await _run_remote(
            cfg,
            f"stack-bootstrap {root} {stack} compose",
            stdin_data=compose_yaml,
            timeout_s=_SSH_BUILD_TIMEOUT_S,
        )
    register_bootstrapped_stack(
        _DEFAULT_CONFIG,
        host,
        stack,
        repo_url=repo_url if source in ("git", "bundle") else "",
    )
    return out


@_audited_tool(annotations=_WRITE)
async def stack_sync(
    host: str,
    stack: str,
    branch: str = "main",
    repo_url: str = "",
    build: bool = True,
    confirm: bool = False,
    verify: bool = False,
    services: list[str] | None = None,
    async_job: bool = False,
) -> str:
    """Sync an allowlisted git-backed stack via a zero-key local git bundle over SSH stdin.

    Resolves repo_url (or host.stack_repos[stack]), creates a single-branch bundle locally (max 50 MiB),
    verifies and fast-forwards on the VM, and runs `docker compose build` -> `up -d --no-build` -> `ps`
    when build=True.
    `services`: optional list of Compose service names to rebuild/recreate (only when build=True).
    In multi-service stacks, inspect `git diff --stat` and pass ONLY the services affected by the
    synced commits to avoid unnecessary rebuilds; omit `services` when shared files/dependencies or
    all services changed.
    `async_job`: when True (requires `build=True`; incompatible with `verify=True`), performs bundle
    verify/fetch/merge and compose config check synchronously, detaches the build/recreate job on the
    host, and returns a `JOB_ID` to monitor via `stack_job_status`. Use for heavy/multi-minute builds.
    When verify=True, runs a post-rollout smoke check (`stack-updates` + `stack-plan`) across the
    whole stack and automatically triggers `stack-rollback` on failure.
    """
    cfg = _get_host(host)
    clean_services = validate_services(services)
    effective_repo = check_stack_sync(
        cfg,
        stack,
        repo_url=repo_url,
        confirm=confirm,
        branch=branch,
        build=build,
        services=clean_services,
        async_job=async_job,
    )
    if async_job and verify:
        raise PolicyError(
            "verify=True cannot be combined with async_job=True; "
            "poll stack_job_status until finished, then run stack_plan/stack_logs."
        )
    if cfg.pve_host and cfg.pve_vmid is not None:
        pve_cfg = _get_host(cfg.pve_host)
        await _require_recent_agent_snapshot(
            pve_cfg,
            cfg.pve_vmid,
            cfg.snapshot_max_age_hours,
            f"stack_sync '{stack}'",
        )
    bundle_bytes = await _create_local_git_bundle(effective_repo, branch=branch)
    mode = "build" if build else "pull-only"
    cmd_parts = ["stack-sync", stack, branch, mode]
    if async_job:
        cmd_parts.append("async")
    cmd_parts.extend(_format_service_tokens(clean_services))
    out = await _run_remote(
        cfg,
        " ".join(cmd_parts),
        stdin_data=bundle_bytes,
        timeout_s=_SSH_BUILD_TIMEOUT_S,
    )
    if verify:
        return await _finalize_verified_rollout(cfg, stack, out)
    return out


@_audited_tool(annotations=_WRITE)
async def stack_rollback(host: str, stack: str, confirm: bool = False) -> str:
    """Roll back a stack to its previously captured .infra-agent-prev state.

    Restores the recorded git HEAD (if in a clean git repo), re-tags previously
    running container images if still present locally, and runs `docker compose up -d`.
    Always requires confirm=True on non-sensitive hosts.
    """
    cfg = _get_host(host)
    check_stack_rollback(cfg, stack, confirm)
    return await _run_remote(cfg, f"stack-rollback {stack}", timeout_s=_SSH_BUILD_TIMEOUT_S)


def _read_env_file(env_file: str) -> str:
    """Read and validate a local .env file's size, NUL absence, and UTF-8 encoding."""
    path = Path(env_file)
    if not path.is_file():
        raise PolicyError(f"env_file not found or not a regular file: '{env_file}'.")
    raw_bytes = path.read_bytes()
    if b"\x00" in raw_bytes:
        raise PolicyError("env_file must not contain NUL bytes.")
    if len(raw_bytes) > _ENV_FILE_MAX_BYTES:
        raise PolicyError(
            f"env_file is {len(raw_bytes)} bytes, exceeding the {_ENV_FILE_MAX_BYTES}-byte limit."
        )
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyError("env_file must be valid UTF-8.") from exc


async def _resolve_env_content(env_file: str, bao_path: str) -> str:
    """Resolve .env content from either a local file or an OpenBao KV v2 path (mutually exclusive)."""
    has_file = bool(env_file.strip())
    has_bao = bool(bao_path.strip())
    if has_file == has_bao:
        raise PolicyError("Provide exactly one of 'env_file' or 'bao_path'.")
    if has_file:
        return await asyncio.to_thread(_read_env_file, env_file)
    clean_path = validate_bao_secret_path(bao_path)
    client = openbao.get_default_client(required=True)
    if client is None:
        raise openbao.OpenBaoError(
            "OpenBao is not configured (set BAO_ADDR, BAO_ROLE_ID, and BAO_SECRET_ID)."
        )
    data = await client.read_kv_v2(clean_path)
    return openbao.render_env_content(data)


@_audited_tool(annotations=_WRITE)
async def stack_env_set(
    host: str,
    stack: str,
    env_file: str = "",
    bao_path: str = "",
    confirm: bool = False,
) -> str:
    """Blind-pipe a .env file or OpenBao KV v2 secret over SSH stdin to <stack_dir>/.env (0600).

    Provide exactly one of:
    - `env_file`: local `.env` path (e.g. from `request_secret(delivery="file")`)
    - `bao_path`: OpenBao KV v2 path under `secret/` (e.g. `secret/apps/prod/whatsapp-api`)
    Validates `KEY=VALUE` syntax, rejects NUL bytes, enforces the 64 KiB cap, and returns only
    key names (`KEY=[SET]`) without ever exposing secret values to the caller.
    """
    cfg = _get_host(host)
    check_stack_env_target(cfg, stack)
    content = await _resolve_env_content(env_file, bao_path)
    keys = check_stack_env_set(cfg, stack, content, confirm=confirm)
    await _run_remote(cfg, f"stack-env-set {stack}", stdin_data=content)
    # INVARIANT: never echo secret values back to the caller; return only validated key names.
    return "\n".join(f"{k}=[SET]" for k in keys)


@_audited_tool(annotations=_WRITE)
async def stack_deploy_app(
    host: str,
    stack: str,
    root: str = "",
    source: Literal["git", "bundle", "compose"] = "git",
    repo_url: str = "",
    compose_yaml: str = "",
    branch: str = "main",
    env_file: str = "",
    bao_path: str = "",
    action: Literal["up", "up-build", "pull-up", "deploy"] = "up-build",
    verify: bool = True,
    confirm: bool = False,
    services: list[str] | None = None,
) -> str:
    """Unified 1-call workflow to bootstrap (optional), set .env (optional), start, and verify an app.

    - Provide `root` (+ `source` and `repo_url`/`compose_yaml`) to bootstrap a new stack first.
    - Provide `env_file` or `bao_path` (not both) to blind-pipe `.env` before starting containers.
    - `services`: optional list of Compose service names to target; in multi-service stacks, pass
      only the changed services to avoid unnecessary rebuilds/restarts.
    - Runs `stack_apply` (`up`, `up-build`, `pull-up`, or `deploy`) and optional post-rollout `verify`.
    """
    cfg = _get_host(host)
    validate_identifier(stack, "stack")
    clean_services = validate_services(services)
    if env_file.strip() and bao_path.strip():
        raise PolicyError("Provide at most one of 'env_file' or 'bao_path', not both.")
    if root:
        check_stack_bootstrap(
            cfg,
            root,
            stack,
            source,
            repo_url=repo_url,
            compose_yaml=compose_yaml,
            confirm=confirm,
            branch=branch,
        )
    env_content: str | None = None
    if env_file.strip():
        env_content = await asyncio.to_thread(_read_env_file, env_file)
    elif bao_path.strip():
        validate_bao_secret_path(bao_path)
        if not root:
            check_stack_env_target(cfg, stack)
            env_content = await _resolve_env_content("", bao_path)

    sections: list[str] = []
    if root:
        if source == "bundle":
            bundle_bytes = await _create_local_git_bundle(repo_url, branch=branch)
            boot_out = await _run_remote(
                cfg,
                f"stack-bootstrap {root} {stack} bundle {repo_url}",
                stdin_data=bundle_bytes,
                timeout_s=_SSH_BUILD_TIMEOUT_S,
            )
        elif source == "git":
            boot_out = await _run_remote(
                cfg,
                f"stack-bootstrap {root} {stack} git {repo_url}",
                timeout_s=_SSH_BUILD_TIMEOUT_S,
            )
        else:
            boot_out = await _run_remote(
                cfg,
                f"stack-bootstrap {root} {stack} compose",
                stdin_data=compose_yaml,
                timeout_s=_SSH_BUILD_TIMEOUT_S,
            )
        register_bootstrapped_stack(
            _DEFAULT_CONFIG,
            host,
            stack,
            repo_url=repo_url if source in ("git", "bundle") else "",
        )
        cfg = _get_host(host)
        sections.append(f"[bootstrap]\n{boot_out}")
        if bao_path.strip():
            check_stack_env_target(cfg, stack)
            env_content = await _resolve_env_content("", bao_path)

    if env_content is not None:
        keys = check_stack_env_set(cfg, stack, env_content, confirm=confirm)
        await _run_remote(cfg, f"stack-env-set {stack}", stdin_data=env_content)
        sections.append("[env]\n" + "\n".join(f"{k}=[SET]" for k in keys))

    clean_services = check_stack_apply(cfg, stack, action, confirm, services=clean_services)
    timeout_s = _SSH_BUILD_TIMEOUT_S if action in _BUILD_STACK_ACTIONS else None
    auth_payload = (
        await _resolve_workstation_registry_auth() if action == "pull-up" else None
    )
    cmd_parts = ["stack-apply", stack, action]
    if auth_payload is not None:
        cmd_parts.append("with-auth")
    cmd_parts.extend(_format_service_tokens(clean_services))
    remote_cmd = " ".join(cmd_parts)
    apply_out = await _run_remote(
        cfg, remote_cmd, stdin_data=auth_payload, timeout_s=timeout_s
    )
    if verify:
        apply_out = await _finalize_verified_rollout(cfg, stack, apply_out)
    sections.append(f"[apply]\n{apply_out}")
    return "\n\n".join(sections)


@_audited_tool(annotations=_WRITE)
async def docker_prune(host: str, confirm: bool = False) -> str:
    """Remove dangling images and build cache only (never volumes, networks or containers)."""
    cfg = _get_host(host)
    check_docker_prune(cfg, confirm)
    return await _run_remote(cfg, "docker-prune")


@_audited_tool(annotations=_WRITE)
async def journal_vacuum(
    host: str,
    vacuum_time: str = "",
    vacuum_size: str = "",
    confirm: bool = False,
) -> str:
    """Vacuum systemd journal logs with bounded retention (vacuum_time e.g. '7d', vacuum_size e.g. '500M')."""
    cfg = _get_host(host)
    v_time, v_size = check_journal_vacuum(cfg, vacuum_time, vacuum_size, confirm)
    args = ["journal-vacuum"]
    if v_time:
        args.append(f"time={v_time}")
    if v_size:
        args.append(f"size={v_size}")
    return await _run_remote(cfg, " ".join(args))


@_audited_tool(annotations=_WRITE)
async def os_security_upgrade(host: str, confirm: bool = False) -> str:
    """Apply security-only OS upgrades via unattended-upgrade.

    Requires a recent agent-* snapshot when pve_host and pve_vmid are configured.
    """
    cfg = _get_host(host)
    check_os_security_upgrade(cfg, confirm)
    if cfg.pve_host and cfg.pve_vmid is not None:
        pve_cfg = _get_host(cfg.pve_host)
        await _require_recent_agent_snapshot(
            pve_cfg,
            cfg.pve_vmid,
            cfg.snapshot_max_age_hours,
            f"os_security_upgrade on '{cfg.name}'",
        )
    return await _run_remote(cfg, "os-security-upgrade", timeout_s=_SSH_BUILD_TIMEOUT_S)


@_audited_tool(annotations=_WRITE)
async def unit_restart(host: str, unit: str, confirm: bool = False) -> str:
    """Restart an allowlisted systemd unit (restart_units); critical hosts require confirm=True."""
    cfg = _get_host(host)
    check_unit_restart(cfg, unit, confirm)
    return await _run_remote(cfg, f"unit-restart {unit}")


@_audited_tool(annotations=_WRITE)
async def pve_guest_action(
    host: str,
    vmid: int,
    action: Literal["start", "stop", "reboot"],
    confirm: bool = False,
) -> str:
    """Start, stop or reboot an allowlisted Proxmox guest (allowed_vmids); stop/reboot need confirm=True."""
    cfg = _get_host(host)
    check_pve_guest_action(cfg, vmid, action, confirm)
    if action in _SNAPSHOT_PVE_GUEST_ACTIONS:
        max_age_hours = _resolve_guest_snapshot_max_age(
            cfg.name, vmid, cfg.snapshot_max_age_hours
        )
        await _require_recent_agent_snapshot(
            cfg,
            vmid,
            max_age_hours,
            f"pve_guest_action '{action}' on VMID {vmid}",
        )
    return await _run_remote(cfg, f"pve-guest {vmid} {action}")


@_audited_tool(annotations=_WRITE)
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


@_audited_tool(annotations=_WRITE)
async def pve_snapshot_gc(
    host: str,
    vmid: int,
    keep: int = 3,
    confirm: bool = False,
) -> str:
    """Prune older 'agent-*' snapshots on an allowlisted Proxmox guest, keeping the newest N.

    Human/manual snapshots are never touched; always requires confirm=True after pve_snapshot_list.
    """
    cfg = _get_host(host)
    check_pve_snapshot_gc(cfg, vmid, keep, confirm)
    return await _run_remote(cfg, f"pve-snapshot-gc {vmid} {keep}")


@_audited_tool(annotations=_WRITE)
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


@_audited_tool(annotations=_WRITE)
async def pve_tags_set(
    host: str,
    vmid: int,
    tags: list[str],
    mode: Literal["merge", "replace", "remove"] = "merge",
    confirm: bool = False,
) -> str:
    """Update flat lowercase tags on a Proxmox guest (`qm/pct set --tags`).

    Standard (4-6 tags/guest; max 12 tags, 40 chars each, `^[a-z0-9][a-z0-9._-]{0,39}$`):
    - Tier (1): `operational` | `critical` | `sensitive` (mirrors hosts.yaml)
    - Management (1): `tofu` | `manual` (plus `template` for templates)
    - Runtime (1-2): `docker`, `lxc`, `windows`, `linux`, `db` (plus `profile-*` from IaC)
    - Workload (1-2): `gateway`, `monitoring`, `apps`, `agents`, `browser`, `cloudflared`, etc.
    - Optional flags: `lab`, `dev`, `gpu`, `ephemeral`, `deprecated`, `backup-skip`
    Put IPs, ports, stacks, versions, dates, free text, and secrets in `pve_notes_set`, never tags.

    Modes:
    - `merge` (default): preserves existing tags and adds normalized new ones.
    - `replace`: overwrites all tags (always requires confirm=True).
    - `remove`: removes only the listed tags (deletes `tags` key if empty).

    Guests carrying the `tofu` tag are managed by `iac/proxmox/` (not ignored by OpenTofu)
    and trigger `always_confirm` (`confirm=True` in `supervised` mode) to avoid unacknowledged drift.
    """
    cfg = _get_host(host)
    current_tags: frozenset[str] | None = None
    if not confirm and get_operation_mode() == "supervised" and cfg.tier != "sensitive":
        validate_vmid(vmid)
        if not cfg.allowed_vmids or vmid in cfg.allowed_vmids:
            current_raw = await _run_remote(cfg, f"pve-tags-get {vmid}")
            current_tags = parse_pve_tags_output(current_raw)
    normalized = check_pve_tags_set(
        cfg, vmid, tags, mode=mode, confirm=confirm, current_tags=current_tags
    )
    joined = ";".join(normalized)
    return await _run_remote(cfg, f"pve-tags-set {vmid} {mode} {joined}")


@_audited_tool(annotations=_WRITE)
async def host_exec(
    host: str,
    command: str,
    timeout_s: int = 30,
    confirm: bool = False,
    stack: str = "",
    tail_lines: int = 0,
) -> str:
    """Run a bounded bash command on a non-sensitive host with secret redaction and truncation.

    Pass `stack` to execute inside that stack's directory, and `tail_lines` (1..500) to keep
    only the final N lines of output when running verbose commands.
    """
    cfg = _get_host(host)
    bounded_timeout = check_host_exec(
        cfg, command, timeout_s=timeout_s, confirm=confirm, stack=stack
    )
    cmd = f"host-exec {bounded_timeout} {stack}" if stack else f"host-exec {bounded_timeout}"
    out = await _run_remote(
        cfg,
        cmd,
        stdin_data=command.encode("utf-8"),
        timeout_s=bounded_timeout + 5,
    )
    if tail_lines > 0:
        limit = max(1, min(tail_lines, 500))
        lines = out.splitlines()
        if len(lines) > limit:
            omitted = len(lines) - limit
            out = f"... ({omitted} earlier lines omitted) ...\n" + "\n".join(lines[-limit:])
    return out


@_audited_tool(annotations=_WRITE)
async def host_register(
    name: str,
    ssh_host: str,
    tier: Literal["operational", "critical"] = "operational",
    pve_host: str = "",
    pve_vmid: int = 0,
    role: str = "",
) -> str:
    """Register a newly provisioned VM/host in hosts.generated.yaml for immediate MCP access."""
    sat_path = register_generated_host(
        _DEFAULT_CONFIG,
        name=name,
        ssh_host=ssh_host,
        tier=tier,
        pve_host=pve_host,
        pve_vmid=pve_vmid if pve_vmid > 0 else None,
        role=role,
    )
    return f"Registered host '{name}' ({ssh_host}, tier={tier}) in {sat_path.name}."


@_audited_tool(annotations=_WRITE)
async def self_update(host: str, confirm: bool = False) -> str:
    """Update remote infra-agent-ctl from the pinned GitHub raw URL (requires confirm=True)."""
    cfg = _get_host(host)
    check_self_update(cfg, confirm)
    return await _run_remote(cfg, "self-update")


@mcp.tool(annotations=_READ)
async def audit_summary(since_hours: int = 168, host: str = "") -> str:
    """Summarize local MCP tool invocations (counts, denials, errors, duration, output chars)."""
    return summarize_audit(
        resolve_audit_log_path(_DEFAULT_CONFIG),
        since_hours=since_hours,
        host=host,
    )


@mcp.resource("infra://hosts", mime_type="application/json")
async def resource_hosts() -> str:
    """Read-only JSON summary of configured hosts, tiers, operation mode, and allowlists."""
    mode = get_operation_mode()
    hosts = load_hosts(_DEFAULT_CONFIG)
    payload = {
        "operation_mode": mode,
        "hosts": [_serialize_host_summary(h, mode) for h in hosts.values()],
    }
    return redact_secrets(json.dumps(payload, indent=2))


@mcp.resource("infra://profiles/{host}", mime_type="text/markdown")
async def resource_profile(host: str) -> str:
    """Read a host's local operational profile (`profiles/<host>.md`), redacted and confined."""
    validate_identifier(host, "host")
    profiles_root = _PROFILES_DIR.resolve()
    target = (profiles_root / f"{host}.md").resolve()
    # INVARIANT: confine profile reads strictly inside profiles/ even through symlinks.
    if not target.is_relative_to(profiles_root):
        raise PolicyError(f"Profile path escapes profiles directory for host '{host}'.")
    if not target.is_file():
        return f"Profile not found for host '{host}' (expected {host}.md in profiles/)."
    raw = target.read_text(encoding="utf-8", errors="replace")
    return _truncate(redact_secrets(raw))


@mcp.resource("infra://audit/summary", mime_type="text/plain")
async def resource_audit_summary() -> str:
    """Read-only summary of recent local MCP tool invocations."""
    return summarize_audit(resolve_audit_log_path(_DEFAULT_CONFIG))


@mcp.prompt()
def triage_fleet(hosts: str = "") -> str:
    """Read-only troubleshooting workflow across the fleet or selected hosts."""
    selected: list[str] = []
    if hosts.strip():
        for raw_name in hosts.split(","):
            name = raw_name.strip()
            if name:
                validate_identifier(name, "host")
                selected.append(name)
    scope = f"hosts={selected}" if selected else "all configured hosts"
    return (
        f"Run a strictly read-only infrastructure triage for {scope}:\n"
        "1. Call `list_hosts` (or read `infra://hosts`) to inspect tiers, `INFRA_AGENT_MODE`, "
        "and allowlisted stacks/units.\n"
        f"2. Call `fleet_triage` ({scope}, `verbose=False`) to get the compact health TSV and "
        "identify degraded containers, failed systemd units/timers, or 24h OOM kills.\n"
        "3. For any degraded target only, fetch bounded filtered logs using `stack_logs` or "
        "`service_logs` with `since` (e.g. `'1h'`), `errors_only=True`, and `grep` to minimize "
        "token usage, plus `unit_status` or `host_vitals` if resource pressure is suspected.\n"
        "4. Summarize root causes and recommended next actions without performing mutations."
    )


@mcp.prompt()
def safe_stack_deploy(host: str, stack: str, services: str = "") -> str:
    """Safe, tier-aware deployment workflow for an allowlisted Compose stack."""
    validate_identifier(host, "host")
    validate_identifier(stack, "stack")
    parsed_services: list[str] = []
    if services.strip():
        for raw_svc in services.split(","):
            svc = raw_svc.strip()
            if svc:
                parsed_services.append(svc)
    clean_services = validate_services(parsed_services)
    if clean_services:
        svc_arg = f", services={list(clean_services)}"
        svc_guidance = f"Target only services={list(clean_services)}"
    else:
        svc_arg = ""
        svc_guidance = (
            "Inspect `git diff --stat` and if only specific services inside a multi-service stack "
            "changed, pass `services=['svc1', ...]` to avoid rebuilding/restarting unrelated services"
        )
    return (
        f"Deploy stack '{stack}' on host '{host}' safely:\n"
        f"1. Inspect `list_hosts` (or `infra://hosts`) and `infra://profiles/{host}` to check "
        "the host tier (`operational`, `critical`, `sensitive`), `INFRA_AGENT_MODE`, maintenance "
        "windows, and whether `pve_host`/`pve_vmid` requires a recent `agent-*` snapshot.\n"
        f"2. Run `stack_plan(host='{host}', stack='{stack}')` and "
        f"`stack_updates(host='{host}')` (or `check_registry=True` for prebuilt registry images) "
        "to review current config, container health, and git/image drift.\n"
        "3. If `sensitive` tier or `observer` mode applies, stop and report read-only findings.\n"
        "4. If PVE-backed without a recent `agent-*` snapshot, create one via "
        "`pve_snapshot_action` before mutating.\n"
        f"5. {svc_guidance}. Execute the update using `stack_sync(..., verify=True{svc_arg})` "
        "for zero-key git bundle stacks or "
        f"`stack_apply(..., action='pull-up'|'up-build'|'deploy', verify=True{svc_arg})` for "
        "registry/VM-built stacks. For heavy/multi-minute builds, pass `async_job=True` (without "
        "`verify=True`) and poll `stack_job_status(host, job_id)` until finished instead of "
        "risking a timeout. If a `CHANGE_REQUEST` is returned, inspect `review_tool` "
        "output and obtain explicit confirmation before retrying with `confirm=True`.\n"
        f"6. Confirm post-rollout health with `stack_logs(host='{host}', stack='{stack}', "
        "lines=50, since='15m', errors_only=True)`."
    )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
