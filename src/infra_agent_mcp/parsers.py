"""Compact parsers for remote infra-agent-ctl text and TSV outputs."""

from __future__ import annotations

import re
from dataclasses import dataclass

_SECTION_RE = re.compile(r"^===\s*(.+?)\s*===$")
_RUNNING_COUNT_RE = re.compile(r"^running:\s*(\d+)\s+containers\b")
_SYSTEMCTL_FOOTER_RE = re.compile(r"^\d+\s+loaded units listed\.?$")
_SYSTEMCTL_HEADER_RE = re.compile(r"^UNIT\s+LOAD\s+ACTIVE\s+SUB\b")
_SYSTEMCTL_LEGEND_RE = re.compile(r"^(?:LOAD|ACTIVE|SUB)\s*=|^To show all\b")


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
