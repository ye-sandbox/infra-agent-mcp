"""Policy enforcement, input validation, and secret redaction."""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
from dataclasses import dataclass, field, replace
from datetime import datetime, time
from pathlib import Path
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from infra_agent_mcp.redaction import (
    _KEY_VALUE_RE as _KEY_VALUE_RE,
)
from infra_agent_mcp.redaction import (
    _PRIVATE_KEY_RE as _PRIVATE_KEY_RE,
)
from infra_agent_mcp.redaction import (
    _TOKEN_RES as _TOKEN_RES,
)
from infra_agent_mcp.redaction import (
    _URL_CREDS_RE as _URL_CREDS_RE,
)
from infra_agent_mcp.redaction import (
    redact_secrets as redact_secrets,
)

Tier = Literal["operational", "critical", "sensitive"]
OperationMode = Literal["observer", "supervised", "standard", "autonomous"]
ConfirmationReason = Literal[
    "always_confirm",
    "critical_tier",
    "supervised_mode",
    "outside_maintenance_window",
]
_VALID_OPERATION_MODES = ("observer", "supervised", "standard", "autonomous")

_IDENT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")

# INVARIANT: VMID bounds must stay identical to validate_vmid() in remote/infra-agent-ctl.
_VMID_MIN = 100
_VMID_MAX = 999_999_999

# INVARIANT: must stay identical to validate_snapshot_name() in remote/infra-agent-ctl;
# matches Proxmox CONFIGID_RE (starts with letter, 2..40 chars of [a-zA-Z0-9_-], no leading '-').
_SNAPSHOT_NAME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_-]{1,39}$")
_SNAPSHOT_AGENT_PREFIX = "agent-"
_DEFAULT_SNAPSHOT_MAX_AGE_HOURS = 2.0
# INVARIANT: bounds must stay identical to pve-snapshot-gc in remote/infra-agent-ctl.
_SNAPSHOT_GC_KEEP_MIN = 1
_SNAPSHOT_GC_KEEP_MAX = 50

# INVARIANT: byte cap must stay identical to PVE_NOTES_MAX_BYTES in remote/infra-agent-ctl.
_PVE_NOTES_MAX_BYTES = 16_384

# INVARIANT: tag regex, count cap, and modes must stay identical to pve-tags-set in remote/infra-agent-ctl;
# flat lowercase tags match Proxmox UI/OpenTofu normalization and forbid ';' / leading '-' injection.
_PVE_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,39}$")
_PVE_TAGS_MAX_COUNT = 12
_PVE_TAGS_MODES = ("merge", "replace", "remove")

# INVARIANT: byte cap must stay identical to COMPOSE_YAML_MAX_BYTES in remote/infra-agent-ctl.
_COMPOSE_YAML_MAX_BYTES = 65_536

# INVARIANT: byte cap must stay identical to GIT_BUNDLE_MAX_BYTES in remote/infra-agent-ctl.
_GIT_BUNDLE_MAX_BYTES = 52_428_800

# INVARIANT: byte cap must stay identical to ENV_FILE_MAX_BYTES in remote/infra-agent-ctl.
_ENV_FILE_MAX_BYTES = 65_536
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# INVARIANT: byte cap must stay identical to DOCKER_AUTH_MAX_BYTES in remote/infra-agent-ctl.
_DOCKER_AUTH_MAX_BYTES = 16_384

# INVARIANT: byte cap and timeout bounds must stay identical to host-exec in remote/infra-agent-ctl.
_HOST_EXEC_MAX_BYTES = 16_384
_HOST_EXEC_TIMEOUT_MIN = 1
_HOST_EXEC_TIMEOUT_MAX = 180

# INVARIANT: must stay identical to validate_since() and validate_log_grep() in remote/infra-agent-ctl.
_LOG_SINCE_RE = re.compile(r"^[0-9]{1,4}[smhd]$")
_LOG_GREP_RE = re.compile(r"^[a-zA-Z0-9._:/-]+$")

# INVARIANT: must stay identical to validate_vacuum_time() and validate_vacuum_size()
# in remote/infra-agent-ctl; bounded retention prevents wiping all journal logs.
_VACUUM_TIME_RE = re.compile(r"^[1-9][0-9]{0,3}[hdw]$")
_VACUUM_TIME_BOUNDS: dict[str, tuple[int, int]] = {"h": (1, 8760), "d": (1, 365), "w": (1, 52)}
_VACUUM_SIZE_RE = re.compile(r"^[1-9][0-9]{0,5}[MG]$")
_VACUUM_SIZE_BOUNDS: dict[str, tuple[int, int]] = {"M": (10, 102400), "G": (1, 100)}

_DEFAULT_TIMEZONE = "America/Sao_Paulo"
_MAINTENANCE_WINDOW_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$")


class PolicyError(ValueError):
    """Raised when an operation violates host policy or input validation."""


def get_operation_mode() -> OperationMode:
    """Return the validated global operation mode from INFRA_AGENT_MODE (default 'standard')."""
    raw = os.environ.get("INFRA_AGENT_MODE", "").strip().lower()
    if not raw:
        return "standard"
    if raw not in _VALID_OPERATION_MODES:
        allowed = ", ".join(_VALID_OPERATION_MODES)
        raise PolicyError(f"Invalid INFRA_AGENT_MODE '{raw}' (expected one of: {allowed}).")
    return raw  # type: ignore[return-value]


def _check_writable(host: HostConfig, action_label: str) -> OperationMode:
    """Fail closed if host is sensitive or global operation mode is observer."""
    mode = get_operation_mode()
    # INVARIANT: sensitive tier and observer mode are strictly read-only and never relaxed.
    if host.tier == "sensitive":
        raise PolicyError(f"Host '{host.name}' is tier 'sensitive': {action_label} is disabled.")
    if mode == "observer":
        raise PolicyError(
            f"Operation mode 'observer' is read-only: {action_label} on host '{host.name}' is disabled."
        )
    return mode


def build_change_request(
    *,
    tool: str,
    host: HostConfig,
    mode: OperationMode,
    target: str,
    action: str,
    reason: ConfirmationReason,
    review_tool: str | None = None,
) -> dict[str, str | None]:
    """Build a deterministic structured CHANGE_REQUEST confirmation payload."""
    return {
        "type": "CHANGE_REQUEST",
        "tool": tool,
        "host": host.name,
        "tier": host.tier,
        "mode": mode,
        "target": target,
        "action": action,
        "reason": reason,
        "review_tool": review_tool,
        "confirm_param": "confirm=True",
    }


def format_change_request(message: str, payload: dict[str, str | None]) -> str:
    """Format a human-readable confirmation error with a machine-parseable CHANGE_REQUEST line."""
    return f"{message}\nCHANGE_REQUEST: {json.dumps(payload, sort_keys=True)}"


def _require_confirm(
    host: HostConfig,
    mode: OperationMode,
    action_label: str,
    confirm: bool,
    *,
    tool: str,
    target: str,
    action: str,
    always_confirm: bool = False,
    review_tool: str | None = None,
    review_hint: str = "",
) -> None:
    """Enforce confirmation rules only when INFRA_AGENT_MODE='supervised'."""
    if confirm or mode != "supervised":
        return
    reason: ConfirmationReason
    if always_confirm:
        reason = "always_confirm"
        msg = f"{action_label} on tier '{host.tier}' host '{host.name}' requires confirm=True{review_hint}."
    elif host.tier == "critical":
        reason = "critical_tier"
        msg = f"Host '{host.name}' is tier 'critical': pass confirm=True{review_hint}."
    elif not is_in_maintenance_window(host):
        reason = "outside_maintenance_window"
        windows = ", ".join(host.maintenance_windows)
        msg = (
            f"{action_label} on host '{host.name}' is outside maintenance_windows "
            f"({windows} {host.timezone}): pass confirm=True{review_hint}."
        )
    elif mode == "supervised":
        reason = "supervised_mode"
        msg = (
            f"Operation mode 'supervised' requires confirm=True on tier '{host.tier}' "
            f"host '{host.name}'{review_hint}."
        )
    else:
        return
    payload = build_change_request(
        tool=tool,
        host=host,
        mode=mode,
        target=target,
        action=action,
        reason=reason,
        review_tool=review_tool,
    )
    raise PolicyError(format_change_request(msg, payload))


@dataclass(frozen=True)
class HostConfig:
    name: str
    ssh_host: str
    tier: Tier
    allowed_stacks: tuple[str, ...] = field(default_factory=tuple)
    allowed_units: tuple[str, ...] = field(default_factory=tuple)
    allowed_containers: tuple[str, ...] = field(
        default_factory=tuple
    )  # empty = any container
    restart_units: tuple[str, ...] = field(default_factory=tuple)
    allowed_vmids: tuple[int, ...] = field(default_factory=tuple)
    allowed_stack_roots: tuple[str, ...] = field(default_factory=tuple)
    allowed_repo_prefixes: tuple[str, ...] = field(default_factory=tuple)
    stack_repos: dict[str, str] = field(default_factory=dict)
    maintenance_windows: tuple[str, ...] = field(default_factory=tuple)
    timezone: str = _DEFAULT_TIMEZONE
    pve_host: str = ""
    pve_vmid: int | None = None
    snapshot_max_age_hours: float = _DEFAULT_SNAPSHOT_MAX_AGE_HOURS
    # Informational metadata only: never consulted by any policy check.
    role: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)


def _validate_repo_url(host_name: str, repo_url: str, allowed_prefixes: tuple[str, ...]) -> None:
    """Validate repo_url syntax, secret-hygiene, and allowed_repo_prefixes membership."""
    if (
        not isinstance(repo_url, str)
        or not repo_url
        or any(c.isspace() for c in repo_url)
        or "\x00" in repo_url
        or repo_url.startswith("-")
    ):
        raise PolicyError(
            "Invalid repo_url: must be non-empty without whitespace, NUL bytes, or leading '-'."
        )
    # INVARIANT: never embed inline credentials/tokens in repo_url.
    if redact_secrets(repo_url) != repo_url:
        raise PolicyError("Invalid repo_url: must not contain embedded credentials or tokens.")
    if allowed_prefixes and not any(repo_url.startswith(prefix) for prefix in allowed_prefixes):
        allowed = ", ".join(allowed_prefixes)
        raise PolicyError(
            f"Repository '{repo_url}' does not match allowed_repo_prefixes for host '{host_name}' "
            f"(allowed: {allowed})."
        )


def _parse_stack_repos(
    host: str,
    raw: object,
    allowed_stacks: tuple[str, ...],
    allowed_prefixes: tuple[str, ...],
) -> dict[str, str]:
    """Parse stack_repos mapping, validating stack names against allowed_stacks and repo prefixes."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyError(f"Host '{host}': stack_repos must be a mapping of stack -> repo_url.")
    parsed: dict[str, str] = {}
    for stack, repo_url in raw.items():
        if not isinstance(stack, str):
            raise PolicyError(f"Host '{host}': stack_repos keys must be stack identifier strings.")
        validate_identifier(stack, "stack")
        if stack not in allowed_stacks:
            allowed = ", ".join(allowed_stacks) or "none configured"
            raise PolicyError(
                f"Host '{host}': stack_repos entry '{stack}' is not in allowed_stacks "
                f"(allowed: {allowed})."
            )
        _validate_repo_url(host, repo_url, allowed_prefixes)
        parsed[stack] = repo_url
    return parsed


def _parse_vmids(host: str, raw: object) -> tuple[int, ...]:
    """Parse allowed_vmids, failing closed on anything that is not a valid Proxmox VMID."""
    vmids: list[int] = []
    for item in raw if isinstance(raw, list) else []:
        if isinstance(item, bool) or not isinstance(item, int) or not _VMID_MIN <= item <= _VMID_MAX:
            raise PolicyError(
                f"Host '{host}': invalid allowed_vmids entry '{item}' "
                f"(integers {_VMID_MIN}..{_VMID_MAX} only)."
            )
        vmids.append(item)
    if raw is not None and not isinstance(raw, list):
        raise PolicyError(f"Host '{host}': allowed_vmids must be a list of integers.")
    return tuple(vmids)


def _parse_pve_host(host: str, raw: object) -> str:
    """Parse optional pve_host reference, failing closed on non-string or invalid identifiers."""
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str):
        raise PolicyError(f"Host '{host}': pve_host must be a host alias string.")
    pve_host = raw.strip()
    if not pve_host:
        return ""
    validate_identifier(pve_host, "pve_host")
    return pve_host


def _parse_pve_vmid(host: str, raw: object) -> int | None:
    """Parse optional pve_vmid, failing closed on anything outside Proxmox VMID bounds."""
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or not _VMID_MIN <= raw <= _VMID_MAX:
        raise PolicyError(
            f"Host '{host}': invalid pve_vmid '{raw}' (integer {_VMID_MIN}..{_VMID_MAX} only)."
        )
    return raw


def _parse_snapshot_max_age_hours(host: str, raw: object) -> float:
    """Parse snapshot_max_age_hours (positive finite number, default 2.0)."""
    if raw is None:
        return _DEFAULT_SNAPSHOT_MAX_AGE_HOURS
    if (
        isinstance(raw, bool)
        or not isinstance(raw, (int, float))
        or not math.isfinite(raw)
        or raw <= 0
    ):
        raise PolicyError(
            f"Host '{host}': snapshot_max_age_hours must be a positive number (got '{raw}')."
        )
    return float(raw)


def _parse_timezone(host: str, raw: object) -> str:
    """Validate an IANA timezone name, defaulting to America/Sao_Paulo."""
    if raw is None or raw == "":
        return _DEFAULT_TIMEZONE
    if not isinstance(raw, str):
        raise PolicyError(f"Host '{host}': timezone must be a string.")
    tz_name = raw.strip()
    if not tz_name:
        return _DEFAULT_TIMEZONE
    try:
        ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as exc:
        raise PolicyError(f"Host '{host}': invalid timezone '{tz_name}'.") from exc
    return tz_name


def _parse_maintenance_windows(host: str, raw: object) -> tuple[str, ...]:
    """Parse HH:MM-HH:MM maintenance windows, failing closed on malformed entries."""
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise PolicyError(
            f"Host '{host}': maintenance_windows must be a list of 'HH:MM-HH:MM' strings."
        )
    windows: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise PolicyError(
                f"Host '{host}': invalid maintenance_windows entry '{item}' (expected 'HH:MM-HH:MM')."
            )
        w = item.strip()
        m = _MAINTENANCE_WINDOW_RE.match(w)
        if not m:
            raise PolicyError(
                f"Host '{host}': invalid maintenance window '{w}' (expected 'HH:MM-HH:MM' 24h)."
            )
        start = time(int(m.group(1)), int(m.group(2)))
        end = time(int(m.group(3)), int(m.group(4)))
        if start == end:
            raise PolicyError(
                f"Host '{host}': maintenance window '{w}' has identical start and end times."
            )
        windows.append(w)
    return tuple(windows)


def is_in_maintenance_window(host: HostConfig, now: datetime | None = None) -> bool:
    """Return True if host has no maintenance_windows or current time falls in one [start, end)."""
    if not host.maintenance_windows:
        return True
    tz = ZoneInfo(host.timezone)
    local_now = (now or datetime.now(tz)).astimezone(tz)
    current = local_now.time().replace(tzinfo=None)
    for w in host.maintenance_windows:
        m = _MAINTENANCE_WINDOW_RE.match(w)
        if not m:
            continue
        start = time(int(m.group(1)), int(m.group(2)))
        end = time(int(m.group(3)), int(m.group(4)))
        # INVARIANT: half-open [start, end) prevents mutations at exact end boundary (e.g. 05:00).
        if start < end:
            if start <= current < end:
                return True
        elif current >= start or current < end:
            return True
    return False


_SATELLITE_ALLOWED_KEYS = frozenset({"allowed_stacks", "stack_repos"})
_SATELLITE_NEW_HOST_KEYS = frozenset(
    {"ssh_host", "tier", "pve_host", "pve_vmid", "role", "tags", "allowed_stacks", "stack_repos"}
)


def generated_hosts_path(config_path: Path) -> Path:
    """Return the path to the gitignored satellite inventory alongside config_path."""
    return config_path.with_name("hosts.generated.yaml")


def _write_satellite_yaml(sat_path: Path, sat_data: dict[str, object]) -> None:
    """Atomically write hosts.generated.yaml with restrictive permissions."""
    rendered = yaml.safe_dump(sat_data, sort_keys=False)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=sat_path.parent,
        prefix=".hosts.generated.",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp.write(rendered)
        tmp_path = Path(tmp.name)
    os.replace(tmp_path, sat_path)


def _merge_new_generated_host(
    name: str,
    sat_cfg: dict[str, object],
    hosts: dict[str, HostConfig],
) -> HostConfig:
    """Build a HostConfig for a newly registered satellite host in hosts.generated.yaml."""
    validate_identifier(name, "host")
    forbidden = set(sat_cfg) - _SATELLITE_NEW_HOST_KEYS
    if forbidden:
        bad = ", ".join(sorted(forbidden))
        raise PolicyError(f"Satellite host '{name}': unsupported fields ({bad}).")
    ssh_host = sat_cfg.get("ssh_host")
    if (
        not isinstance(ssh_host, str)
        or not ssh_host.strip()
        or ssh_host.startswith("-")
        or any(c.isspace() for c in ssh_host)
    ):
        raise PolicyError(f"Satellite host '{name}': invalid ssh_host.")
    tier = sat_cfg.get("tier", "operational")
    if tier not in ("operational", "critical"):
        raise PolicyError(f"Satellite host '{name}': tier must be 'operational' or 'critical'.")
    pve_host = sat_cfg.get("pve_host") or ""
    if pve_host:
        if not isinstance(pve_host, str) or pve_host not in hosts:
            raise PolicyError(f"Satellite host '{name}': pve_host '{pve_host}' is not defined in hosts.")
    raw_vmid = sat_cfg.get("pve_vmid")
    pve_vmid: int | None = None
    if raw_vmid is not None:
        if isinstance(raw_vmid, bool) or not isinstance(raw_vmid, int):
            raise PolicyError(f"Satellite host '{name}': pve_vmid must be an integer.")
        validate_vmid(raw_vmid)
        pve_vmid = raw_vmid
    role = str(sat_cfg.get("role") or "")
    tags = tuple(str(t) for t in (sat_cfg.get("tags") or ()))
    sat_stacks = tuple(str(s) for s in (sat_cfg.get("allowed_stacks") or ()))
    for s in sat_stacks:
        validate_identifier(s, "stack")
    sat_repos = _parse_stack_repos(name, sat_cfg.get("stack_repos"), sat_stacks, ())
    return HostConfig(
        name=name,
        ssh_host=ssh_host,
        tier=tier,
        allowed_stacks=sat_stacks,
        stack_repos=sat_repos,
        pve_host=str(pve_host),
        pve_vmid=pve_vmid,
        role=role,
        tags=tags,
    )


def _merge_generated_hosts(hosts: dict[str, HostConfig], sat_path: Path) -> dict[str, HostConfig]:
    """Perform an additive-only merge of hosts.generated.yaml into loaded hosts."""
    if not sat_path.exists():
        return hosts
    sat_raw = yaml.safe_load(sat_path.read_text(encoding="utf-8")) or {}
    if not isinstance(sat_raw, dict):
        raise PolicyError(f"Satellite inventory '{sat_path}' must be a YAML mapping.")
    sat_hosts = sat_raw.get("hosts", {})
    if not isinstance(sat_hosts, dict):
        raise PolicyError(f"Satellite inventory '{sat_path}': 'hosts' must be a mapping.")

    for name, sat_cfg in sat_hosts.items():
        if sat_cfg is None:
            continue
        if not isinstance(sat_cfg, dict):
            raise PolicyError(f"Satellite host '{name}': entry must be a mapping.")
        if name not in hosts:
            hosts[name] = _merge_new_generated_host(name, sat_cfg, hosts)
            continue
        forbidden_keys = set(sat_cfg) - _SATELLITE_ALLOWED_KEYS
        if forbidden_keys:
            bad = ", ".join(sorted(forbidden_keys))
            raise PolicyError(
                f"Satellite host '{name}' cannot modify protected fields ({bad}); "
                "only allowed_stacks and stack_repos are permitted."
            )
        host = hosts[name]
        raw_stacks = sat_cfg.get("allowed_stacks")
        if raw_stacks is not None and not isinstance(raw_stacks, list):
            raise PolicyError(f"Satellite host '{name}': allowed_stacks must be a list.")
        sat_stacks: list[str] = []
        for s in raw_stacks or ():
            if not isinstance(s, str):
                raise PolicyError(f"Satellite host '{name}': allowed_stacks entries must be strings.")
            validate_identifier(s, "stack")
            sat_stacks.append(s)

        if host.tier == "sensitive" and (sat_stacks or sat_cfg.get("stack_repos")):
            raise PolicyError(
                f"Host '{name}' is tier 'sensitive' (read-only): "
                "hosts.generated.yaml cannot add stacks or repos."
            )

        merged_stacks = tuple(dict.fromkeys([*host.allowed_stacks, *sat_stacks]))
        sat_repos = _parse_stack_repos(
            name, sat_cfg.get("stack_repos"), merged_stacks, host.allowed_repo_prefixes
        )
        # INVARIANT: additive-only merge — primary hosts.yaml entries take precedence on conflict.
        merged_repos = {**sat_repos, **host.stack_repos}
        hosts[name] = replace(host, allowed_stacks=merged_stacks, stack_repos=merged_repos)
    return hosts


def load_hosts(config_path: Path) -> dict[str, HostConfig]:
    """Load host inventory and policies from a YAML file, merging hosts.generated.yaml."""
    if not config_path.exists():
        raise FileNotFoundError(f"Hosts config not found: {config_path}")
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    hosts_raw = raw.get("hosts", {})
    hosts: dict[str, HostConfig] = {}
    for name, cfg in hosts_raw.items():
        tier = cfg.get("tier", "sensitive")
        if tier not in ("operational", "critical", "sensitive"):
            raise PolicyError(f"Invalid tier '{tier}' for host '{name}'")
        # INVARIANT: sensitive hosts are read-only; check_unit_restart() refuses them, so a
        # restart_units entry would be dead config that misleads operators. Fail closed at load.
        if tier == "sensitive" and cfg.get("restart_units"):
            raise PolicyError(
                f"Host '{name}' is tier 'sensitive' (read-only): remove restart_units "
                "or change the tier to 'critical' or 'operational'."
            )
        vmids = _parse_vmids(name, cfg.get("allowed_vmids"))
        # INVARIANT: same rationale as restart_units; pve_guest_action refuses sensitive hosts.
        if tier == "sensitive" and vmids:
            raise PolicyError(
                f"Host '{name}' is tier 'sensitive' (read-only): remove allowed_vmids "
                "or change the tier to 'critical' or 'operational'."
            )
        # INVARIANT: same rationale as restart_units; stack_bootstrap refuses sensitive hosts.
        if tier == "sensitive" and cfg.get("allowed_stack_roots"):
            raise PolicyError(
                f"Host '{name}' is tier 'sensitive' (read-only): remove allowed_stack_roots "
                "or change the tier to 'critical' or 'operational'."
            )
        if tier == "sensitive" and cfg.get("allowed_repo_prefixes"):
            raise PolicyError(
                f"Host '{name}' is tier 'sensitive' (read-only): remove allowed_repo_prefixes "
                "or change the tier to 'critical' or 'operational'."
            )
        if tier == "sensitive" and cfg.get("stack_repos"):
            raise PolicyError(
                f"Host '{name}' is tier 'sensitive' (read-only): remove stack_repos "
                "or change the tier to 'critical' or 'operational'."
            )
        maintenance_windows = _parse_maintenance_windows(name, cfg.get("maintenance_windows"))
        timezone = _parse_timezone(name, cfg.get("timezone"))
        # INVARIANT: sensitive hosts are read-only; maintenance_windows would be dead config.
        if tier == "sensitive" and maintenance_windows:
            raise PolicyError(
                f"Host '{name}' is tier 'sensitive' (read-only): remove maintenance_windows "
                "or change the tier to 'critical' or 'operational'."
            )
        pve_host = _parse_pve_host(name, cfg.get("pve_host"))
        pve_vmid = _parse_pve_vmid(name, cfg.get("pve_vmid"))
        if tier == "sensitive" and (
            pve_host or pve_vmid is not None or cfg.get("snapshot_max_age_hours") is not None
        ):
            raise PolicyError(
                f"Host '{name}' is tier 'sensitive' (read-only): remove pve_host/pve_vmid/"
                "snapshot_max_age_hours or change the tier to 'critical' or 'operational'."
            )
        if bool(pve_host) != (pve_vmid is not None):
            raise PolicyError(
                f"Host '{name}': pve_host and pve_vmid must both be configured together."
            )
        snapshot_max_age_hours = _parse_snapshot_max_age_hours(
            name, cfg.get("snapshot_max_age_hours")
        )
        allowed_stacks = tuple(cfg.get("allowed_stacks") or ())
        allowed_repo_prefixes = tuple(cfg.get("allowed_repo_prefixes") or ())
        stack_repos = _parse_stack_repos(
            name, cfg.get("stack_repos"), allowed_stacks, allowed_repo_prefixes
        )
        hosts[name] = HostConfig(
            name=name,
            ssh_host=cfg["ssh_host"],
            tier=tier,
            allowed_stacks=allowed_stacks,
            allowed_units=tuple(cfg.get("allowed_units") or ()),
            allowed_containers=tuple(cfg.get("allowed_containers") or ()),
            restart_units=tuple(cfg.get("restart_units") or ()),
            allowed_vmids=vmids,
            allowed_stack_roots=tuple(cfg.get("allowed_stack_roots") or ()),
            allowed_repo_prefixes=allowed_repo_prefixes,
            stack_repos=stack_repos,
            maintenance_windows=maintenance_windows,
            timezone=timezone,
            pve_host=pve_host,
            pve_vmid=pve_vmid,
            snapshot_max_age_hours=snapshot_max_age_hours,
            role=str(cfg.get("role") or ""),
            tags=tuple(str(t) for t in cfg.get("tags") or ()),
        )
    for host_cfg in hosts.values():
        if host_cfg.pve_host and host_cfg.pve_host not in hosts:
            raise PolicyError(
                f"Host '{host_cfg.name}': pve_host '{host_cfg.pve_host}' is not defined in hosts."
            )
    return _merge_generated_hosts(hosts, generated_hosts_path(config_path))


def register_bootstrapped_stack(
    config_path: Path,
    host_name: str,
    stack: str,
    repo_url: str = "",
) -> bool:
    """Persist a newly bootstrapped stack (and optional repo_url) into hosts.generated.yaml."""
    validate_identifier(stack, "stack")
    if get_operation_mode() == "observer":
        return False
    hosts = load_hosts(config_path)
    if host_name not in hosts or hosts[host_name].tier == "sensitive":
        return False
    host = hosts[host_name]
    if repo_url:
        _validate_repo_url(host_name, repo_url, host.allowed_repo_prefixes)

    sat_path = generated_hosts_path(config_path)
    sat_data: dict[str, object] = {}
    if sat_path.exists():
        loaded = yaml.safe_load(sat_path.read_text(encoding="utf-8")) or {}
        if isinstance(loaded, dict):
            sat_data = loaded
    sat_hosts = sat_data.setdefault("hosts", {})
    if not isinstance(sat_hosts, dict):
        sat_hosts = {}
        sat_data["hosts"] = sat_hosts
    entry = sat_hosts.setdefault(host_name, {})
    if not isinstance(entry, dict):
        entry = {}
        sat_hosts[host_name] = entry

    stacks_list = list(entry.get("allowed_stacks") or ())
    changed = False
    if stack not in host.allowed_stacks and stack not in stacks_list:
        stacks_list.append(stack)
        entry["allowed_stacks"] = stacks_list
        changed = True

    if repo_url:
        repos_map = dict(entry.get("stack_repos") or {})
        if stack not in host.stack_repos and stack not in repos_map:
            repos_map[stack] = repo_url
            entry["stack_repos"] = repos_map
            changed = True

    if not changed:
        return False

    _write_satellite_yaml(sat_path, sat_data)
    return True


def register_generated_host(
    config_path: Path,
    name: str,
    ssh_host: str,
    tier: Literal["operational", "critical"] = "operational",
    pve_host: str = "",
    pve_vmid: int | None = None,
    role: str = "",
) -> Path:
    """Register or update a non-primary host in hosts.generated.yaml."""
    if get_operation_mode() == "observer":
        raise PolicyError("Operation mode 'observer' is read-only: host_register is disabled.")
    validate_identifier(name, "host")
    if (
        not isinstance(ssh_host, str)
        or not ssh_host.strip()
        or ssh_host.startswith("-")
        or any(c.isspace() for c in ssh_host)
    ):
        raise PolicyError(f"Invalid ssh_host: '{ssh_host}'.")
    if tier not in ("operational", "critical"):
        raise PolicyError(f"Invalid tier '{tier}' for generated host (use 'operational' or 'critical').")

    raw_primary = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    primary_hosts = raw_primary.get("hosts", {}) if isinstance(raw_primary, dict) else {}
    if isinstance(primary_hosts, dict) and name in primary_hosts:
        raise PolicyError(f"Host '{name}' is already defined in primary inventory '{config_path}'.")

    hosts = load_hosts(config_path)
    if pve_host:
        validate_identifier(pve_host, "pve_host")
        if pve_host not in hosts:
            raise PolicyError(f"pve_host '{pve_host}' is not defined in hosts.")
    if pve_vmid is not None:
        validate_vmid(pve_vmid)

    sat_path = generated_hosts_path(config_path)
    sat_data: dict[str, object] = {}
    if sat_path.exists():
        loaded = yaml.safe_load(sat_path.read_text(encoding="utf-8")) or {}
        if isinstance(loaded, dict):
            sat_data = loaded
    sat_hosts = sat_data.setdefault("hosts", {})
    if not isinstance(sat_hosts, dict):
        sat_hosts = {}
        sat_data["hosts"] = sat_hosts

    entry: dict[str, object] = {"ssh_host": ssh_host, "tier": tier}
    if pve_host:
        entry["pve_host"] = pve_host
    if pve_vmid is not None:
        entry["pve_vmid"] = pve_vmid
    if role:
        entry["role"] = role
    existing = sat_hosts.get(name)
    if isinstance(existing, dict):
        for k in ("allowed_stacks", "stack_repos"):
            if k in existing:
                entry[k] = existing[k]
    sat_hosts[name] = entry
    _write_satellite_yaml(sat_path, sat_data)
    return sat_path


def validate_identifier(value: str, label: str = "identifier") -> str:
    """Ensure identifiers contain only safe characters (no shell metacharacters or paths)."""
    # INVARIANT: Must stay identical to validate_ident() in remote/infra-agent-ctl;
    # leading '-' is forbidden to prevent flag injection into docker/journalctl.
    if not _IDENT_RE.match(value) or ".." in value:
        raise PolicyError(f"Invalid {label}: '{value}'")
    return value


def validate_vmid(vmid: int) -> int:
    """Ensure Proxmox VMID is a valid integer within Proxmox bounds."""
    if isinstance(vmid, bool) or not isinstance(vmid, int) or not _VMID_MIN <= vmid <= _VMID_MAX:
        raise PolicyError(f"Invalid vmid: '{vmid}' (integers {_VMID_MIN}..{_VMID_MAX} only).")
    return vmid


def validate_snapshot_name(name: str) -> str:
    """Ensure Proxmox snapshot names match CONFIGID_RE and cannot inject CLI flags."""
    if not _SNAPSHOT_NAME_RE.match(name):
        raise PolicyError(
            f"Invalid snapshot name: '{name}' (must match ^[a-zA-Z][a-zA-Z0-9_-]{{1,39}}$)."
        )
    return name


def validate_since(since: str) -> str:
    """Validate an optional relative log lookback duration such as '15m', '1h', or '7d'."""
    if not since:
        return ""
    if not _LOG_SINCE_RE.match(since) or int(since[:-1]) < 1:
        raise PolicyError(
            f"Invalid since duration: '{since}' (expected <1..9999><s|m|h|d>, e.g. '15m', '1h', '7d')."
        )
    return since


def validate_log_grep(grep: str) -> str:
    """Validate an optional fixed-string log filter token (no spaces, metacharacters, or leading '-')."""
    if not grep:
        return ""
    if len(grep) > 64 or grep.startswith("-") or not _LOG_GREP_RE.match(grep):
        raise PolicyError(
            f"Invalid grep filter: '{grep}' (1..64 chars from [a-zA-Z0-9._:/-], no leading '-')."
        )
    return grep


def validate_vacuum_time(vacuum_time: str) -> str:
    """Validate an optional bounded journald retention time (e.g. '1h', '7d', '2w')."""
    if not vacuum_time:
        return ""
    if not _VACUUM_TIME_RE.match(vacuum_time):
        raise PolicyError(
            f"Invalid vacuum_time: '{vacuum_time}' (expected <num><h|d|w>, e.g. '24h', '7d', '2w')."
        )
    lo, hi = _VACUUM_TIME_BOUNDS[vacuum_time[-1]]
    num = int(vacuum_time[:-1])
    if not lo <= num <= hi:
        raise PolicyError(
            f"Invalid vacuum_time: '{vacuum_time}' ({vacuum_time[-1]} must be {lo}..{hi})."
        )
    return vacuum_time


def validate_vacuum_size(vacuum_size: str) -> str:
    """Validate an optional bounded journald retention size (e.g. '100M', '1G')."""
    if not vacuum_size:
        return ""
    if not _VACUUM_SIZE_RE.match(vacuum_size):
        raise PolicyError(
            f"Invalid vacuum_size: '{vacuum_size}' (expected <num><M|G>, e.g. '100M', '1G')."
        )
    lo, hi = _VACUUM_SIZE_BOUNDS[vacuum_size[-1]]
    num = int(vacuum_size[:-1])
    if not lo <= num <= hi:
        raise PolicyError(
            f"Invalid vacuum_size: '{vacuum_size}' ({vacuum_size[-1]} must be {lo}..{hi})."
        )
    return vacuum_size


# INVARIANT: cap must stay identical to MAX_COMPOSE_SERVICES in remote/infra-agent-ctl.
_MAX_COMPOSE_SERVICES = 32
_MAX_STORED_JOBS = 50

# INVARIANT: must stay identical to validate_job_id() in remote/infra-agent-ctl;
# forbids leading '-', '.', and path separators so job files stay strictly inside JOBS_DIR.
_JOB_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$")

_STACK_APPLY_ACTIONS = ("pull", "up", "restart", "pull-up", "build", "up-build", "deploy", "down")
_ASYNC_STACK_ACTIONS = ("build", "up-build", "deploy")


def validate_job_id(job_id: str) -> None:
    """Validate an async build job identifier for strict path confinement."""
    if not isinstance(job_id, str) or not _JOB_ID_RE.match(job_id):
        raise PolicyError(
            f"Invalid job_id: '{job_id}' "
            "(expected 8..64 chars matching ^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$)."
        )


def validate_services(services: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    """Validate an optional list of Compose service names, preserving order without duplicates."""
    if not services:
        return ()
    if not isinstance(services, (list, tuple)):
        raise PolicyError("services must be a list of service name strings.")
    deduped: list[str] = []
    for raw in services:
        if not isinstance(raw, str):
            raise PolicyError(f"Invalid service: expected string, got {type(raw).__name__}.")
        validate_identifier(raw, "service")
        if raw not in deduped:
            deduped.append(raw)
    if len(deduped) > _MAX_COMPOSE_SERVICES:
        raise PolicyError(
            f"Too many services ({len(deduped)}); maximum allowed is {_MAX_COMPOSE_SERVICES}."
        )
    return tuple(deduped)


def check_stack_apply(
    host: HostConfig,
    stack: str,
    action: str,
    confirm: bool,
    services: list[str] | tuple[str, ...] | None = None,
    async_job: bool = False,
) -> tuple[str, ...]:
    """Enforce per-tier and global operation mode policy before dispatching stack-apply."""
    validate_identifier(stack, "stack")
    if action not in _STACK_APPLY_ACTIONS:
        raise PolicyError(
            f"Unsupported stack action: '{action}' "
            "(use pull, up, restart, pull-up, build, up-build, deploy or down)."
        )
    if async_job and action not in _ASYNC_STACK_ACTIONS:
        allowed_async = ", ".join(_ASYNC_STACK_ACTIONS)
        raise PolicyError(
            f"async_job=True is only supported for build actions ({allowed_async}), "
            f"not '{action}'."
        )
    clean_services = validate_services(services)
    # INVARIANT: mirrored in remote/infra-agent-ctl; `docker compose down` does not accept service names.
    if clean_services and action == "down":
        raise PolicyError(
            "services cannot be specified when action='down' "
            "(docker compose down operates on the whole stack)."
        )
    mode = _check_writable(host, "stack mutations")
    if host.allowed_stacks and stack not in host.allowed_stacks:
        allowed = ", ".join(host.allowed_stacks)
        raise PolicyError(
            f"Stack '{stack}' is not in allowed_stacks for host '{host.name}' (allowed: {allowed})."
        )
    # INVARIANT: `down` tears down running containers and networks (though never volumes),
    # so it requires confirm=True on every non-sensitive tier, including operational.
    action_label = "Stack action 'down'" if action == "down" else f"Stack action '{action}'"
    if clean_services:
        action_label = f"{action_label} (services: {', '.join(clean_services)})"
    _require_confirm(
        host,
        mode,
        action_label,
        confirm,
        tool="stack_apply",
        target=stack,
        action=action,
        always_confirm=(action == "down"),
        review_tool="stack_plan",
        review_hint=" after running stack_plan",
    )
    return clean_services


def check_stack_bootstrap(
    host: HostConfig,
    root: str,
    stack: str,
    source: str,
    repo_url: str = "",
    compose_yaml: str = "",
    confirm: bool = False,
    branch: str = "main",
) -> None:
    """Enforce per-tier policy, root/repo allowlists, and secret checks before stack-bootstrap."""
    validate_identifier(root, "root")
    validate_identifier(stack, "stack")
    if source not in ("git", "bundle", "compose"):
        raise PolicyError(
            f"Unsupported bootstrap source: '{source}' (use git, bundle or compose)."
        )
    mode = _check_writable(host, "stack bootstrap")
    if host.allowed_stack_roots and root not in host.allowed_stack_roots:
        allowed = ", ".join(host.allowed_stack_roots)
        raise PolicyError(
            f"Stack root '{root}' is not in allowed_stack_roots for host '{host.name}' "
            f"(allowed: {allowed})."
        )
    if source in ("git", "bundle"):
        validate_identifier(branch, "branch")
        _validate_repo_url(host.name, repo_url, host.allowed_repo_prefixes)
    else:
        if not compose_yaml or not compose_yaml.strip():
            raise PolicyError("compose_yaml is required when source='compose'.")
        if "\x00" in compose_yaml:
            raise PolicyError("compose_yaml must not contain NUL bytes.")
        encoded_len = len(compose_yaml.encode("utf-8"))
        if encoded_len > _COMPOSE_YAML_MAX_BYTES:
            raise PolicyError(
                f"compose_yaml is {encoded_len} bytes, exceeding the {_COMPOSE_YAML_MAX_BYTES}-byte limit."
            )
        # INVARIANT: never write inline secrets into compose files; fail closed if redaction changes input.
        if redact_secrets(compose_yaml) != compose_yaml:
            raise PolicyError(
                "compose_yaml appears to contain secrets or credentials; use .env on the host instead."
            )
    _require_confirm(
        host,
        mode,
        f"Bootstrap stack '{stack}'",
        confirm,
        tool="stack_bootstrap",
        target=stack,
        action=source,
    )


def check_stack_sync(
    host: HostConfig,
    stack: str,
    repo_url: str = "",
    confirm: bool = False,
    branch: str = "main",
    build: bool = True,
    services: list[str] | tuple[str, ...] | None = None,
    async_job: bool = False,
) -> str:
    """Enforce per-tier policy, stack allowlist, and repo prefix allowlist before stack-sync."""
    validate_identifier(stack, "stack")
    validate_identifier(branch, "branch")
    clean_services = validate_services(services)
    # INVARIANT: mirrored in remote/infra-agent-ctl; pull-only mode skips docker compose.
    if clean_services and not build:
        raise PolicyError(
            "services cannot be specified when build=False (pull-only mode does not run docker compose)."
        )
    if async_job and not build:
        raise PolicyError(
            "async_job=True requires build=True (pull-only sync is synchronous)."
        )
    mode = _check_writable(host, "stack sync")
    if host.allowed_stacks and stack not in host.allowed_stacks:
        allowed = ", ".join(host.allowed_stacks)
        raise PolicyError(
            f"Stack '{stack}' is not in allowed_stacks for host '{host.name}' (allowed: {allowed})."
        )
    effective_repo = repo_url or host.stack_repos.get(stack, "")
    if not effective_repo:
        raise PolicyError(
            f"No repo_url provided and stack '{stack}' is not configured in stack_repos "
            f"for host '{host.name}'."
        )
    _validate_repo_url(host.name, effective_repo, host.allowed_repo_prefixes)
    action_label = f"Stack sync '{stack}'"
    if clean_services:
        action_label = f"{action_label} (services: {', '.join(clean_services)})"
    _require_confirm(
        host,
        mode,
        action_label,
        confirm,
        tool="stack_sync",
        target=stack,
        action="sync",
        review_tool="stack_plan",
        review_hint=" after running stack_plan",
    )
    return effective_repo


def check_stack_rollback(host: HostConfig, stack: str, confirm: bool = False) -> None:
    """Enforce per-tier and stack allowlist policy before dispatching stack-rollback."""
    validate_identifier(stack, "stack")
    mode = _check_writable(host, "stack rollback")
    if host.allowed_stacks and stack not in host.allowed_stacks:
        allowed = ", ".join(host.allowed_stacks)
        raise PolicyError(
            f"Stack '{stack}' is not in allowed_stacks for host '{host.name}' (allowed: {allowed})."
        )
    # INVARIANT: stack-rollback runs `git reset --hard` to the previous commit and recreates
    # containers, so it always requires confirm=True on every non-sensitive tier.
    _require_confirm(
        host,
        mode,
        f"Stack rollback '{stack}'",
        confirm,
        tool="stack_rollback",
        target=stack,
        action="rollback",
        always_confirm=True,
        review_tool="stack_plan",
        review_hint=" after running stack_plan",
    )


def check_unit_restart(host: HostConfig, unit: str, confirm: bool) -> None:
    """Enforce per-tier and global operation mode policy for systemd unit restarts."""
    validate_identifier(unit, "unit")
    mode = _check_writable(host, "unit restarts")
    if host.restart_units and unit not in host.restart_units:
        allowed = ", ".join(host.restart_units)
        raise PolicyError(
            f"Unit '{unit}' is not in restart_units for host '{host.name}' (allowed: {allowed})."
        )
    _require_confirm(
        host,
        mode,
        f"Unit restart '{unit}'",
        confirm,
        tool="unit_restart",
        target=unit,
        action="restart",
        review_tool="service_logs",
        review_hint=" after reviewing service_logs",
    )


def check_docker_prune(host: HostConfig, confirm: bool) -> None:
    """Enforce per-tier and global operation mode policy for pruning dangling images and build cache."""
    mode = _check_writable(host, "docker prune")
    _require_confirm(
        host,
        mode,
        "Docker prune",
        confirm,
        tool="docker_prune",
        target=host.name,
        action="prune",
        review_tool="host_vitals",
        review_hint=" after reviewing host_vitals",
    )


def check_journal_vacuum(
    host: HostConfig,
    vacuum_time: str,
    vacuum_size: str,
    confirm: bool,
) -> tuple[str, str]:
    """Enforce per-tier policy and bounded retention for journald log vacuuming."""
    v_time = validate_vacuum_time(vacuum_time)
    v_size = validate_vacuum_size(vacuum_size)
    if not v_time and not v_size:
        raise PolicyError(
            "journal_vacuum requires at least one of vacuum_time (e.g. '7d') or vacuum_size (e.g. '500M')."
        )
    mode = _check_writable(host, "journal vacuum")
    parts = ([f"time={v_time}"] if v_time else []) + ([f"size={v_size}"] if v_size else [])
    _require_confirm(
        host,
        mode,
        f"Journal vacuum ({', '.join(parts)})",
        confirm,
        tool="journal_vacuum",
        target=host.name,
        action="vacuum",
        review_tool="host_vitals",
        review_hint=" after reviewing host_vitals",
    )
    return v_time, v_size


def check_os_security_upgrade(host: HostConfig, confirm: bool) -> None:
    """Enforce per-tier and global operation mode policy for security-only OS upgrades."""
    mode = _check_writable(host, "OS security upgrade")
    _require_confirm(
        host,
        mode,
        "OS security upgrade (unattended-upgrade)",
        confirm,
        tool="os_security_upgrade",
        target=host.name,
        action="upgrade",
        review_tool="os_updates",
        review_hint=" after reviewing os_updates",
    )


def check_pve_guest_action(host: HostConfig, vmid: int, action: str, confirm: bool) -> None:
    """Enforce per-tier and global operation mode policy for Proxmox guest start/stop/reboot."""
    if action not in ("start", "stop", "reboot"):
        raise PolicyError(f"Unsupported guest action: '{action}' (use start, stop or reboot).")
    validate_vmid(vmid)
    mode = _check_writable(host, "guest actions")
    if host.allowed_vmids and vmid not in host.allowed_vmids:
        allowed = ", ".join(str(v) for v in host.allowed_vmids)
        raise PolicyError(
            f"VMID {vmid} is not in allowed_vmids for host '{host.name}' (allowed: {allowed})."
        )
    # INVARIANT: stop/reboot interrupt running workloads, so they need confirm even on operational.
    _require_confirm(
        host,
        mode,
        f"Guest action '{action}'",
        confirm,
        tool="pve_guest_action",
        target=str(vmid),
        action=action,
        always_confirm=(action != "start"),
        review_tool="pve_status",
        review_hint=" after reviewing pve_status",
    )


def check_pve_snapshot_action(
    host: HostConfig,
    vmid: int,
    action: str,
    name: str,
    confirm: bool,
) -> None:
    """Enforce per-tier policy and namespace guardrails for Proxmox snapshots."""
    if action not in ("create", "rollback", "delete"):
        raise PolicyError(
            f"Unsupported snapshot action: '{action}' (use create, rollback or delete)."
        )
    validate_vmid(vmid)
    validate_snapshot_name(name)
    mode = _check_writable(host, "snapshot mutations")
    if host.allowed_vmids and vmid not in host.allowed_vmids:
        allowed = ", ".join(str(v) for v in host.allowed_vmids)
        raise PolicyError(
            f"VMID {vmid} is not in allowed_vmids for host '{host.name}' (allowed: {allowed})."
        )
    # INVARIANT: mirrored in remote/infra-agent-ctl; agent mutations are namespaced under
    # 'agent-' so human/backup snapshots can never be overwritten or deleted.
    if action in ("create", "delete") and not name.startswith(_SNAPSHOT_AGENT_PREFIX):
        raise PolicyError(
            f"Snapshot '{action}' requires a name starting with '{_SNAPSHOT_AGENT_PREFIX}' "
            f"(got '{name}')."
        )
    # INVARIANT: rollback overwrites live guest state and delete removes recovery points,
    # so both require confirm=True on every tier; create is direct on operational and
    # requires confirm=True on critical.
    _require_confirm(
        host,
        mode,
        f"Snapshot action '{action}'",
        confirm,
        tool="pve_snapshot_action",
        target=f"{vmid}:{name}",
        action=action,
        always_confirm=(action != "create"),
        review_tool="pve_snapshot_list",
        review_hint=" after reviewing pve_snapshot_list",
    )


def check_pve_snapshot_gc(
    host: HostConfig,
    vmid: int,
    keep: int,
    confirm: bool,
) -> None:
    """Enforce per-tier policy and retention bounds for Proxmox agent-* snapshot GC."""
    validate_vmid(vmid)
    if (
        isinstance(keep, bool)
        or not isinstance(keep, int)
        or not _SNAPSHOT_GC_KEEP_MIN <= keep <= _SNAPSHOT_GC_KEEP_MAX
    ):
        raise PolicyError(
            f"Invalid keep count: '{keep}' "
            f"(integers {_SNAPSHOT_GC_KEEP_MIN}..{_SNAPSHOT_GC_KEEP_MAX} only)."
        )
    mode = _check_writable(host, "snapshot retention GC")
    if host.allowed_vmids and vmid not in host.allowed_vmids:
        allowed = ", ".join(str(v) for v in host.allowed_vmids)
        raise PolicyError(
            f"VMID {vmid} is not in allowed_vmids for host '{host.name}' (allowed: {allowed})."
        )
    # INVARIANT: GC deletes older agent-* recovery points, so require confirm=True on every tier.
    _require_confirm(
        host,
        mode,
        f"Snapshot GC (keep={keep})",
        confirm,
        tool="pve_snapshot_gc",
        target=str(vmid),
        action=f"gc-keep-{keep}",
        always_confirm=True,
        review_tool="pve_snapshot_list",
        review_hint=" after reviewing pve_snapshot_list",
    )


def validate_pve_tags(tags: list[str] | tuple[str, ...]) -> tuple[str, ...]:
    """Validate, deduplicate, and sort flat lowercase Proxmox guest tags."""
    if not isinstance(tags, (list, tuple)) or not tags:
        raise PolicyError(
            "Tags must be a non-empty list of lowercase flat strings "
            "(e.g. ['operational', 'manual', 'docker', 'apps'])."
        )
    normalized: set[str] = set()
    for raw in tags:
        if not isinstance(raw, str) or not _PVE_TAG_RE.match(raw) or ".." in raw:
            raise PolicyError(
                f"Invalid Proxmox tag: {raw!r}. Use flat lowercase tags matching "
                "^[a-z0-9][a-z0-9._-]{0,39}$ without '..' (e.g. 'critical', 'docker', 'apps')."
            )
        normalized.add(raw)
    if len(normalized) > _PVE_TAGS_MAX_COUNT:
        raise PolicyError(
            f"Too many tags ({len(normalized)}); maximum is {_PVE_TAGS_MAX_COUNT} per guest."
        )
    return tuple(sorted(normalized))


def parse_pve_tags_output(raw: str) -> frozenset[str]:
    """Parse a Proxmox `;`-separated tag line (from pve-tags-get) into a frozenset."""
    cleaned = raw.strip()
    if not cleaned:
        return frozenset()
    return frozenset(part.strip().lower() for part in cleaned.split(";") if part.strip())


def check_pve_tags_set(
    host: HostConfig,
    vmid: int,
    tags: list[str] | tuple[str, ...],
    mode: str = "merge",
    confirm: bool = False,
    *,
    current_tags: frozenset[str] | None = None,
) -> tuple[str, ...]:
    """Enforce tier, allowlist, tag syntax, and OpenTofu drift guard for Proxmox guest tags."""
    validate_vmid(vmid)
    if mode not in _PVE_TAGS_MODES:
        allowed_modes = ", ".join(_PVE_TAGS_MODES)
        raise PolicyError(f"Unsupported tag mode: '{mode}' (use {allowed_modes}).")
    op_mode = _check_writable(host, "VM tag mutations")
    if host.allowed_vmids and vmid not in host.allowed_vmids:
        allowed = ", ".join(str(v) for v in host.allowed_vmids)
        raise PolicyError(
            f"VMID {vmid} is not in allowed_vmids for host '{host.name}' (allowed: {allowed})."
        )
    normalized = validate_pve_tags(tags)
    # INVARIANT: keep OpenTofu-managed guests (tag 'tofu') outside ignore_changes and require
    # explicit confirm=True before mutating their tags, plus on 'replace' (drops existing tags).
    is_tofu_guest = current_tags is not None and "tofu" in current_tags
    removes_tofu = mode == "remove" and "tofu" in normalized
    always_confirm = mode == "replace" or is_tofu_guest or removes_tofu
    if is_tofu_guest:
        label = "VM tag update on OpenTofu-managed guest (tag 'tofu' — may drift from iac/proxmox/)"
    elif removes_tofu:
        label = "VM tag removal of 'tofu' marker"
    elif mode == "replace":
        label = "VM tag replace (overwrites all existing tags)"
    else:
        label = f"VM tag {mode}"
    _require_confirm(
        host,
        op_mode,
        label,
        confirm,
        tool="pve_tags_set",
        target=str(vmid),
        action=f"tags_{mode}",
        always_confirm=always_confirm,
        review_tool="pve_tags_get",
        review_hint=" after reviewing pve_tags_get",
    )
    return normalized


def check_pve_notes_set(host: HostConfig, vmid: int, notes: str, confirm: bool) -> None:
    """Enforce per-tier policy, byte cap, and fail-closed secret check for Proxmox VM notes."""
    validate_vmid(vmid)
    mode = _check_writable(host, "VM notes mutations")
    if host.allowed_vmids and vmid not in host.allowed_vmids:
        allowed = ", ".join(str(v) for v in host.allowed_vmids)
        raise PolicyError(
            f"VMID {vmid} is not in allowed_vmids for host '{host.name}' (allowed: {allowed})."
        )
    if "\x00" in notes:
        raise PolicyError("Notes payload must not contain NUL bytes.")
    encoded_len = len(notes.encode("utf-8"))
    if encoded_len > _PVE_NOTES_MAX_BYTES:
        raise PolicyError(
            f"Notes payload is {encoded_len} bytes, exceeding the {_PVE_NOTES_MAX_BYTES}-byte limit."
        )
    # INVARIANT: never publish secrets/credentials into Proxmox VM notes; fail closed if
    # redaction would modify the payload.
    if redact_secrets(notes) != notes:
        raise PolicyError(
            "Notes payload appears to contain secrets or credentials; scrub before writing to Proxmox."
        )
    _require_confirm(
        host,
        mode,
        "VM notes update",
        confirm,
        tool="pve_notes_set",
        target=str(vmid),
        action="notes_set",
        review_tool="pve_notes_get",
        review_hint=" after reviewing pve_notes_get",
    )


def check_self_update(host: HostConfig, confirm: bool) -> None:
    """Enforce per-tier policy and confirmation for updating remote infra-agent-ctl."""
    mode = _check_writable(host, "self-update")
    # INVARIANT: replacing the ForceCommand dispatcher binary is a control-plane mutation;
    # require explicit confirm=True on every writable tier.
    _require_confirm(
        host,
        mode,
        "self_update",
        confirm,
        tool="self_update",
        target=host.name,
        action="self_update",
        always_confirm=True,
    )


def validate_env_content(content: str) -> list[str]:
    """Validate .env KEY=VALUE syntax, NUL-byte absence, and byte cap; return key names."""
    if "\x00" in content:
        raise PolicyError("env_file must not contain NUL bytes.")
    encoded_len = len(content.encode("utf-8"))
    if encoded_len > _ENV_FILE_MAX_BYTES:
        raise PolicyError(
            f"env_file is {encoded_len} bytes, exceeding the {_ENV_FILE_MAX_BYTES}-byte limit."
        )
    keys: list[str] = []
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in raw_line:
            raise PolicyError(f"Invalid .env syntax at line {lineno}: expected KEY=VALUE.")
        key, _ = raw_line.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.match(key):
            raise PolicyError(
                f"Invalid .env key '{key}' at line {lineno}: "
                "must match ^[A-Za-z_][A-Za-z0-9_]*$."
            )
        if key not in keys:
            keys.append(key)
    if not keys:
        raise PolicyError("env_file must contain at least one KEY=VALUE entry.")
    return keys


def validate_bao_secret_path(bao_path: str) -> str:
    """Validate an OpenBao KV v2 secret path and raise PolicyError on malformed input."""
    from infra_agent_mcp.openbao import validate_bao_path

    try:
        return validate_bao_path(bao_path)
    except ValueError as exc:
        raise PolicyError(str(exc)) from exc


def check_stack_env_target(host: HostConfig, stack: str) -> OperationMode:
    """Fail closed on host tier, operation mode, or stack allowlist before fetching secrets."""
    validate_identifier(stack, "stack")
    mode = _check_writable(host, "stack .env provisioning")
    if host.allowed_stacks and stack not in host.allowed_stacks:
        allowed = ", ".join(host.allowed_stacks)
        raise PolicyError(
            f"Stack '{stack}' is not in allowed_stacks for host '{host.name}' (allowed: {allowed})."
        )
    return mode


def check_stack_env_set(
    host: HostConfig,
    stack: str,
    env_content: str,
    confirm: bool = False,
) -> list[str]:
    """Enforce tier/mode policy, stack allowlist, and .env syntax before stack-env-set."""
    mode = check_stack_env_target(host, stack)
    keys = validate_env_content(env_content)
    _require_confirm(
        host,
        mode,
        f"Stack .env update for '{stack}'",
        confirm,
        tool="stack_env_set",
        target=stack,
        action="env_set",
    )
    return keys


def check_host_exec(
    host: HostConfig,
    command: str,
    timeout_s: int = 30,
    confirm: bool = False,
    stack: str = "",
) -> int:
    """Enforce tier/mode policy, payload bounds, timeout bounds, and optional stack before host-exec."""
    mode = _check_writable(host, "host_exec")
    if stack:
        validate_identifier(stack, "stack")
        if host.allowed_stacks and stack not in host.allowed_stacks:
            allowed = ", ".join(host.allowed_stacks)
            raise PolicyError(
                f"Stack '{stack}' not in allowed_stacks for host '{host.name}' (allowed: {allowed})."
            )
    if not isinstance(command, str) or not command.strip():
        raise PolicyError("command must be a non-empty string.")
    if "\x00" in command:
        raise PolicyError("command must not contain NUL bytes.")
    encoded_len = len(command.encode("utf-8"))
    if encoded_len > _HOST_EXEC_MAX_BYTES:
        raise PolicyError(
            f"command is {encoded_len} bytes, exceeding the {_HOST_EXEC_MAX_BYTES}-byte limit."
        )
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or timeout_s < _HOST_EXEC_TIMEOUT_MIN:
        raise PolicyError(
            f"Invalid timeout_s: '{timeout_s}' "
            f"(integers {_HOST_EXEC_TIMEOUT_MIN}..{_HOST_EXEC_TIMEOUT_MAX} only)."
        )
    bounded_timeout = min(timeout_s, _HOST_EXEC_TIMEOUT_MAX)
    _require_confirm(
        host,
        mode,
        "Host command execution",
        confirm,
        tool="host_exec",
        target=host.name,
        action="exec",
    )
    return bounded_timeout
