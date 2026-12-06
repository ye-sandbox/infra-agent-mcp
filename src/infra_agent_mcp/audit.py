"""Local JSONL audit logging and compact usage summary for MCP tool calls."""

from __future__ import annotations

import json
import os
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

AuditStatus = Literal["ok", "denied", "error"]

_DISABLED_VALUES = frozenset({"0", "off", "false", "none", "disabled"})
_MAX_SINCE_HOURS = 8760


def resolve_audit_log_path(hosts_config_path: Path) -> Path | None:
    """Resolve the local JSONL audit log path from INFRA_AGENT_AUDIT_LOG.

    Returns None when explicitly disabled; otherwise defaults to ``audit.jsonl``
    beside ``hosts_config_path``.
    """
    raw = os.environ.get("INFRA_AGENT_AUDIT_LOG", "").strip()
    if raw.lower() in _DISABLED_VALUES:
        return None
    if raw:
        return Path(raw)
    return hosts_config_path.parent / "audit.jsonl"


def record_audit_event(
    log_path: Path | None,
    *,
    tool: str,
    host: str,
    status: AuditStatus,
    duration_ms: int,
    output_chars: int,
) -> None:
    """Append a single metadata-only audit event to ``log_path`` (fail-safe)."""
    if log_path is None:
        return
    # INVARIANT: Never log tool arguments, stdin payloads, or output text so
    # secrets (.env, notes, compose_yaml, tokens) cannot leak into audit.jsonl.
    entry = {
        "ts": datetime.now(UTC).isoformat(timespec="seconds"),
        "tool": tool,
        "host": host,
        "status": status,
        "duration_ms": max(0, duration_ms),
        "output_chars": max(0, output_chars),
    }
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
    except OSError:
        # INVARIANT: Audit I/O failure must never break live infrastructure operations.
        return


def _parse_events(
    log_path: Path,
    cutoff: datetime,
    host_filter: str,
) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    with log_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            raw = line.strip()
            if not raw:
                continue
            try:
                item = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict):
                continue
            ts_raw = item.get("ts")
            if not isinstance(ts_raw, str):
                continue
            try:
                ts = datetime.fromisoformat(ts_raw)
            except ValueError:
                continue
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=UTC)
            if ts < cutoff:
                continue
            if host_filter and item.get("host") != host_filter:
                continue
            events.append(item)
    return events


def summarize_audit(
    log_path: Path | None,
    *,
    since_hours: int = 168,
    host: str = "",
) -> str:
    """Return a compact TSV summary of recorded MCP tool calls."""
    if log_path is None:
        return "Audit logging is disabled (INFRA_AGENT_AUDIT_LOG=off)."
    if not log_path.exists():
        return f"No audit events recorded yet ({log_path})."

    bounded_hours = max(1, min(_MAX_SINCE_HOURS, since_hours))
    cutoff = datetime.now(UTC) - timedelta(hours=bounded_hours)
    events = _parse_events(log_path, cutoff, host.strip())
    if not events:
        scope = f" for host '{host.strip()}'" if host.strip() else ""
        return f"No audit events in the last {bounded_hours}h{scope}."

    totals = {"ok": 0, "denied": 0, "error": 0}
    total_chars = 0
    by_tool: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "ok": 0, "denied": 0, "error": 0, "ms": 0, "chars": 0}
    )
    by_host: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "ok": 0, "denied": 0, "error": 0}
    )

    for ev in events:
        tool_name = str(ev.get("tool") or "unknown")
        host_name = str(ev.get("host") or "-")
        status = str(ev.get("status") or "error")
        if status not in totals:
            status = "error"
        ms = int(ev.get("duration_ms") or 0)
        chars = int(ev.get("output_chars") or 0)

        totals[status] += 1
        total_chars += chars

        t_bucket = by_tool[tool_name]
        t_bucket["total"] += 1
        t_bucket[status] += 1
        t_bucket["ms"] += ms
        t_bucket["chars"] += chars

        h_bucket = by_host[host_name]
        h_bucket["total"] += 1
        h_bucket[status] += 1

    lines = [
        f"window_hours={bounded_hours}\ttotal={len(events)}\tok={totals['ok']}"
        f"\tdenied={totals['denied']}\terror={totals['error']}\toutput_chars={total_chars}",
        "",
        "TOOL\tTOTAL\tOK\tDENIED\tERROR\tAVG_MS\tOUTPUT_CHARS",
    ]
    for tool_name, stats in sorted(by_tool.items(), key=lambda kv: (-kv[1]["total"], kv[0])):
        avg_ms = stats["ms"] // stats["total"]
        lines.append(
            f"{tool_name}\t{stats['total']}\t{stats['ok']}\t{stats['denied']}"
            f"\t{stats['error']}\t{avg_ms}\t{stats['chars']}"
        )

    lines.extend(["", "HOST\tTOTAL\tOK\tDENIED\tERROR"])
    for host_name, stats in sorted(by_host.items(), key=lambda kv: (-kv[1]["total"], kv[0])):
        lines.append(
            f"{host_name}\t{stats['total']}\t{stats['ok']}\t{stats['denied']}\t{stats['error']}"
        )
    return "\n".join(lines)
