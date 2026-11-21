"""Policy enforcement, input validation, and secret redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml

Tier = Literal["operational", "critical", "sensitive"]

_IDENT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_URL_CREDS_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")
_TOKEN_RES = (
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
)
_KEY_VALUE_RE = re.compile(
    r"(?i)([\w.\-\"']*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|pwd|auth|credential|bearer|cookie)"
    r"[\w.\-\"']*\s*[:=]\s*)(?!\[REDACTED\])\S.*"
)


class PolicyError(ValueError):
    """Raised when an operation violates host policy or input validation."""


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
    # Informational metadata only: never consulted by any policy check.
    role: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)


def load_hosts(config_path: Path) -> dict[str, HostConfig]:
    """Load host inventory and policies from a YAML file."""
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
        hosts[name] = HostConfig(
            name=name,
            ssh_host=cfg["ssh_host"],
            tier=tier,
            allowed_stacks=tuple(cfg.get("allowed_stacks") or ()),
            allowed_units=tuple(cfg.get("allowed_units") or ()),
            allowed_containers=tuple(cfg.get("allowed_containers") or ()),
            restart_units=tuple(cfg.get("restart_units") or ()),
            role=str(cfg.get("role") or ""),
            tags=tuple(str(t) for t in cfg.get("tags") or ()),
        )
    return hosts


def validate_identifier(value: str, label: str = "identifier") -> str:
    """Ensure identifiers contain only safe characters (no shell metacharacters or paths)."""
    if not _IDENT_RE.match(value) or ".." in value:
        raise PolicyError(f"Invalid {label}: '{value}'")
    return value


def check_stack_apply(host: HostConfig, stack: str, action: str, confirm: bool) -> None:
    """Enforce per-tier mutation policy before dispatching stack-apply."""
    validate_identifier(stack, "stack")
    if action not in ("pull", "up", "restart"):
        raise PolicyError(f"Unsupported stack action: '{action}'")
    if host.tier == "sensitive":
        raise PolicyError(
            f"Host '{host.name}' is tier 'sensitive': stack mutations are disabled."
        )
    if stack not in host.allowed_stacks:
        allowed = ", ".join(host.allowed_stacks) or "none configured"
        raise PolicyError(
            f"Stack '{stack}' is not in allowed_stacks for host '{host.name}' (allowed: {allowed})."
        )
    if host.tier == "critical" and not confirm:
        raise PolicyError(
            f"Host '{host.name}' is tier 'critical': pass confirm=True after running stack_plan."
        )


def check_unit_restart(host: HostConfig, unit: str, confirm: bool) -> None:
    """Enforce per-tier policy for systemd unit restarts."""
    validate_identifier(unit, "unit")
    if host.tier == "sensitive":
        raise PolicyError(
            f"Host '{host.name}' is tier 'sensitive': unit restarts are disabled."
        )
    if unit not in host.restart_units:
        allowed = ", ".join(host.restart_units) or "none configured"
        raise PolicyError(
            f"Unit '{unit}' is not in restart_units for host '{host.name}' (allowed: {allowed})."
        )
    if host.tier == "critical" and not confirm:
        raise PolicyError(
            f"Host '{host.name}' is tier 'critical': pass confirm=True after reviewing service_logs."
        )


def redact_secrets(text: str) -> str:
    """Mask credentials while keeping key names so agents retain debugging context."""
    text = _PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    text = _URL_CREDS_RE.sub(r"\1[REDACTED]@", text)
    for pattern in _TOKEN_RES:
        text = pattern.sub("[REDACTED_TOKEN]", text)
    return "\n".join(
        _KEY_VALUE_RE.sub(r"\1[REDACTED]", line) for line in text.splitlines()
    )
