"""Compact parsers for remote infra-agent-ctl text and TSV outputs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from zoneinfo import ZoneInfo

_SECTION_RE = re.compile(r"^===\s*(.+?)\s*===$")
_RUNNING_COUNT_RE = re.compile(r"^running:\s*(\d+)\s+containers\b")
_SYSTEMCTL_FOOTER_RE = re.compile(r"^\d+\s+loaded units listed\.?$")
_SYSTEMCTL_HEADER_RE = re.compile(r"^UNIT\s+LOAD\s+ACTIVE\s+SUB\b")
# INVARIANT: systemd >= 25x emits a multi-line legend ("Legend: LOAD   → ...",
# "ACTIVE → ...", "SUB    → ..."); older/C-locale builds use "=" or "->".
_SYSTEMCTL_LEGEND_RE = re.compile(
    r"^(?:Legend:|(?:LOAD|ACTIVE|SUB)\s*(?:=|→|->)|To show all\b)"
)
_PVE_SNAP_TREE_PREFIX_RE = re.compile(r"^[ \t|`+\\]*->\s*")
_PVE_SNAPTIME_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:?\d{2})?)(?:\s+(.*))?$"
)


@dataclass(frozen=True)
class TriageSummary:
    """Structured summary parsed from `infra-agent-ctl triage` output."""

    failed_containers: tuple[str, ...] = ()
    unhealthy_containers: tuple[str, ...] = ()
    running_count: str = "0"
    running_lines: tuple[str, ...] = ()
    failed_units: tuple[str, ...] = ()
    failed_timers: tuple[str, ...] = ()
    oom_kills: tuple[str, ...] = ()
    degraded_logs: tuple[str, ...] = ()

    @property
    def is_healthy(self) -> bool:
        return not (
            self.failed_containers
            or self.unhealthy_containers
            or self.failed_units
            or self.failed_timers
            or self.oom_kills
        )


def _split_sections(raw: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = ""
    for line in raw.splitlines():
        match = _SECTION_RE.match(line.strip())
        if match:
            current = match.group(1)
            sections.setdefault(current, [])
            continue
        if current:
            sections[current].append(line)
    return sections


def _non_empty(lines: list[str]) -> tuple[str, ...]:
    return tuple(line.strip() for line in lines if line.strip())


def _parse_systemctl_failed(lines: list[str]) -> tuple[str, ...]:
    items: list[str] = []
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if _SYSTEMCTL_HEADER_RE.match(line) or _SYSTEMCTL_LEGEND_RE.match(line):
            continue
        if _SYSTEMCTL_FOOTER_RE.match(line):
            continue
        items.append(line)
    return tuple(items)


def _parse_oom_lines(lines: list[str]) -> tuple[str, ...]:
    return tuple(
        line.strip()
        for line in lines
        if line.strip() and not line.strip().startswith("-- ")
    )


def parse_triage_output(raw: str) -> TriageSummary:
    """Parse `infra-agent-ctl triage [verbose]` output into counts and failure lines."""
    sections = _split_sections(raw)
    failed_ct = _non_empty(sections.get("FAILED CONTAINERS (restarting/exited)", []))
    unhealthy_ct = _non_empty(sections.get("UNHEALTHY CONTAINERS", []))

    docker_notice = " ".join(sections.get("DOCKER", []))
    running_section = list(_non_empty(sections.get("RUNNING CONTAINERS", [])))
    running_lines: tuple[str, ...] = ()
    if "not installed" in docker_notice:
        running_count = "n/a"
    elif running_section:
        count_match = _RUNNING_COUNT_RE.match(running_section[0])
        if count_match:
            running_count = count_match.group(1)
        else:
            running_lines = tuple(running_section)
            running_count = str(len(running_lines))
    else:
        running_count = "0"

    return TriageSummary(
        failed_containers=failed_ct,
        unhealthy_containers=unhealthy_ct,
        running_count=running_count,
        running_lines=running_lines,
        failed_units=_parse_systemctl_failed(sections.get("FAILED SYSTEMD UNITS", [])),
        failed_timers=_parse_systemctl_failed(sections.get("FAILED TIMERS", [])),
        oom_kills=_parse_oom_lines(sections.get("RECENT OOM KILLS (24h)", [])),
        degraded_logs=_non_empty(sections.get("DEGRADED LOGS", [])),
    )


def parse_stack_updates_tsv(raw: str) -> list[dict[str, str]]:
    """Parse `stack-updates` TSV rows into structured dictionaries."""
    rows: list[dict[str, str]] = []
    for line in raw.splitlines():
        cols = line.split("\t")
        if len(cols) != 5:
            continue
        if cols[0] == "STACK" and cols[4] == "STATUS":
            continue
        rows.append(
            {
                "stack": cols[0],
                "running": cols[1],
                "git": cols[2],
                "image": cols[3],
                "status": cols[4],
            }
        )
    return rows


def parse_listening_sockets(raw: str) -> tuple[str, ...]:
    """Extract listening socket lines from `network-status` output."""
    sections = _split_sections(raw)
    lines = sections.get("LISTENING SOCKETS (ss -tulpn)", [])
    sockets: list[str] = []
    for raw_line in lines:
        line = " ".join(raw_line.split())
        if not line or line.startswith("Netid ") or "not installed" in line:
            continue
        sockets.append(line)
    return tuple(sockets)


@dataclass(frozen=True)
class PveSnapshot:
    """Snapshot entry parsed from Proxmox `qm/pct listsnapshot` output."""

    name: str
    snaptime: datetime | None = None
    description: str = ""


def parse_pve_snapshots(raw: str) -> list[PveSnapshot]:
    """Parse Proxmox `qm/pct listsnapshot` output into PveSnapshot entries."""
    snapshots: list[PveSnapshot] = []
    for line in raw.splitlines():
        cleaned = _PVE_SNAP_TREE_PREFIX_RE.sub("", line).strip()
        if not cleaned:
            continue
        parts = cleaned.split(None, 1)
        name = parts[0]
        if len(parts) == 1:
            snapshots.append(PveSnapshot(name=name))
            continue
        rest = parts[1].strip()
        match = _PVE_SNAPTIME_RE.match(rest)
        if match:
            try:
                snaptime = datetime.fromisoformat(match.group(1))
            except ValueError:
                snaptime = None
            desc = (match.group(2) or "").strip()
            snapshots.append(PveSnapshot(name=name, snaptime=snaptime, description=desc))
        elif rest.startswith("no-more-keys"):
            desc = rest[len("no-more-keys") :].strip()
            snapshots.append(PveSnapshot(name=name, snaptime=None, description=desc))
        else:
            snapshots.append(PveSnapshot(name=name, snaptime=None, description=rest))
    return snapshots


def latest_recent_agent_snapshot(
    snapshots: list[PveSnapshot],
    max_age_hours: float,
    tz_name: str = "America/Sao_Paulo",
    now: datetime | None = None,
) -> PveSnapshot | None:
    """Return the newest `agent-*` snapshot within `max_age_hours`, or None."""
    tz = ZoneInfo(tz_name)
    ref_now = now if now is not None else datetime.now(tz)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=tz)
    max_age_s = max_age_hours * 3600.0
    best: PveSnapshot | None = None
    best_dt: datetime | None = None
    for snap in snapshots:
        if not snap.name.startswith("agent-") or snap.snaptime is None:
            continue
        snap_dt = snap.snaptime if snap.snaptime.tzinfo is not None else snap.snaptime.replace(tzinfo=tz)
        age_s = (ref_now - snap_dt).total_seconds()
        # Allow up to 5 minutes of forward clock skew between workstation and PVE host.
        if -300.0 <= age_s <= max_age_s and (best_dt is None or snap_dt > best_dt):
            best = snap
            best_dt = snap_dt
    return best
