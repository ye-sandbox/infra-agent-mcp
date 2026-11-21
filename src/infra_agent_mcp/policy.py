"""Policy enforcement, input validation, and secret redaction."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

import yaml

Tier = Literal["operational", "critical", "sensitive"]

_IDENT_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_SECRET_LINE_RE = re.compile(
    r"(?i)^.*(?:password|secret|token|api[_-]?key|private[_-]?key|pwd|auth|credential|bearer|cookie)\s*[:=].*$"
)


class PolicyError(ValueError):
    """Raised when an operation violates host policy or input validation."""


@dataclass(frozen=True)
class HostConfig:
    name: str
    ssh_host: str
    tier: Tier
    stacks_root: str = "/opt/stacks"
    allowed_stacks: tuple[str, ...] = field(default_factory=tuple)
    allowed_units: tuple[str, ...] = field(default_factory=tuple)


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
        hosts[name] = HostConfig(
            name=name,
            ssh_host=cfg["ssh_host"],
            tier=tier,
            stacks_root=cfg.get("stacks_root", "/opt/stacks"),
            allowed_stacks=tuple(cfg.get("allowed_stacks") or ()),
            allowed_units=tuple(cfg.get("allowed_units") or ()),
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
        raise PolicyError(f"Host '{host.name}' is tier 'sensitive': stack mutations are disabled.")
    if stack not in host.allowed_stacks:
        raise PolicyError(f"Stack '{stack}' is not in allowed_stacks for host '{host.name}'.")
    if host.tier == "critical" and not confirm:
        raise PolicyError(
            f"Host '{host.name}' is tier 'critical': pass confirm=True after running stack_plan."
        )


def redact_secrets(text: str) -> str:
    """Mask lines that look like credentials, tokens, or secrets."""
    out_lines: list[str] = []
    for line in text.splitlines():
        if _SECRET_LINE_RE.match(line):
            out_lines.append("[REDACTED_SECRET_LINE]")
        else:
            out_lines.append(line)
    return "\n".join(out_lines)
