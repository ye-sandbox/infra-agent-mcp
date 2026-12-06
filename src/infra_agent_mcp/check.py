"""Zero-token fleet pre-check CLI for scheduled agent cron gates (e.g. Hermes Agent)."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from infra_agent_mcp import server
from infra_agent_mcp.parsers import (
    parse_listening_sockets,
    parse_stack_updates_tsv,
    parse_triage_output,
)
from infra_agent_mcp.policy import HostConfig, PolicyError, load_hosts, redact_secrets, validate_identifier

DEFAULT_COOLDOWN_SECONDS = 21_600  # 6 hours
DEFAULT_STATE_TTL_SECONDS = 7 * 86_400
_MAX_FINDINGS_IN_PAYLOAD = 25
_MAX_SUMMARY_CHARS = 220

_PID_FD_RE = re.compile(r",pid=\d+,fd=\d+")
_LEADING_TS_RE = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
)


def _clean_text(value: str, max_chars: int = _MAX_SUMMARY_CHARS) -> str:
    collapsed = " ".join(redact_secrets(value).split())
    if len(collapsed) > max_chars:
        return collapsed[: max_chars - 3] + "..."
    return collapsed


def _normalize_oom_summary(line: str) -> str:
    without_ts = _LEADING_TS_RE.sub("", line.strip())
    return _clean_text(without_ts)


def _normalize_socket_line(line: str) -> str:
    # INVARIANT: strip ephemeral PID/FD numbers from `ss -tulpn` so service restarts
    # on the same listening port do not trigger false-positive cron wakeups.
    return _clean_text(_PID_FD_RE.sub("", line))


def _make_finding(kind: str, host: str, tier: str, target: str, summary: str) -> dict[str, str]:
    clean_summary = _clean_text(summary)
    raw_sig = f"{kind}|{host}|{target}|{clean_summary}".encode()
    signature = hashlib.sha256(raw_sig).hexdigest()[:16]
    return {
        "signature": signature,
        "kind": kind,
        "host": host,
        "tier": tier,
        "target": target,
        "summary": clean_summary,
    }


def _extract_triage_findings(cfg: HostConfig, raw: str) -> list[dict[str, str]]:
    summary = parse_triage_output(raw)
    findings: list[dict[str, str]] = []
    for line in summary.failed_containers:
        target = line.split("\t", 1)[0].strip() or "container"
        findings.append(_make_finding("container_failed", cfg.name, cfg.tier, target, line))
    for line in summary.unhealthy_containers:
        target = line.split("\t", 1)[0].strip() or "container"
        findings.append(_make_finding("container_unhealthy", cfg.name, cfg.tier, target, line))
    for line in summary.failed_units:
        target = line.lstrip("● ").split(None, 1)[0]
        findings.append(_make_finding("systemd_failed", cfg.name, cfg.tier, target, line))
    for line in summary.failed_timers:
        target = line.lstrip("● ").split(None, 1)[0]
        findings.append(_make_finding("timer_failed", cfg.name, cfg.tier, target, line))
    for line in summary.oom_kills:
        findings.append(
            _make_finding("oom_kill", cfg.name, cfg.tier, "kernel", _normalize_oom_summary(line))
        )
    return findings


def _extract_stack_findings(cfg: HostConfig, tsv: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for row in parse_stack_updates_tsv(tsv):
        if row["status"] == "ok":
            continue
        desc = (
            f"status={row['status']} running={row['running']} "
            f"git={row['git']} image={row['image']}"
        )
        findings.append(_make_finding("stack_drift", cfg.name, cfg.tier, row["stack"], desc))
    return findings


def _extract_network_findings(cfg: HostConfig, raw: str) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for line in parse_listening_sockets(raw):
        norm = _normalize_socket_line(line)
        parts = norm.split()
        target = f"{parts[0]}:{parts[4]}" if len(parts) >= 5 else norm[:40]
        findings.append(_make_finding("listening_socket", cfg.name, cfg.tier, target, norm))
    return findings


def load_state(state_file: Path, now_ts: int, ttl_seconds: int = DEFAULT_STATE_TTL_SECONDS) -> dict[str, Any]:
    """Load persisted check signatures, pruning entries older than ttl_seconds."""
    if not state_file.is_file():
        return {}
    try:
        raw = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    entries = raw.get("signatures") if isinstance(raw, dict) else None
    if not isinstance(entries, dict):
        return {}
    cutoff = now_ts - ttl_seconds
    return {
        sig: dict(meta)
        for sig, meta in entries.items()
        if isinstance(meta, dict) and int(meta.get("last_seen", 0)) >= cutoff
    }


def save_state(state_file: Path, signatures: dict[str, dict[str, Any]]) -> None:
    """Atomically write check state JSON to disk."""
    state_file.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"version": 1, "signatures": signatures}, indent=2, sort_keys=True) + "\n"
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=state_file.parent,
        prefix=f".{state_file.name}.",
        suffix=".tmp",
        delete=False,
    ) as tmp:
        tmp.write(payload)
        tmp_name = tmp.name
    os.replace(tmp_name, state_file)


def evaluate_findings(
    findings: list[dict[str, str]],
    prior_state: dict[str, dict[str, Any]],
    *,
    cooldown_seconds: int,
    now_ts: int,
    init_baseline: bool = False,
) -> tuple[list[dict[str, str]], list[dict[str, str]], int, dict[str, dict[str, Any]]]:
    """Classify active findings into new, recurring (post-cooldown), suppressed count, and active state."""
    # INVARIANT: only currently active findings remain in state so resolved issues that
    # regress later trigger an immediate alert rather than being suppressed by old cooldowns.
    updated: dict[str, dict[str, Any]] = {}
    new_findings: list[dict[str, str]] = []
    recurring_findings: list[dict[str, str]] = []
    suppressed_count = 0

    for item in findings:
        sig = item["signature"]
        prev = prior_state.get(sig)
        if prev is None:
            updated[sig] = {
                "first_seen": now_ts,
                "last_seen": now_ts,
                "last_alerted_at": now_ts,
                "kind": item["kind"],
                "host": item["host"],
                "target": item["target"],
            }
            if not init_baseline:
                new_findings.append(item)
            continue

        last_alerted_at = int(prev.get("last_alerted_at", 0))
        entry = dict(prev)
        entry["last_seen"] = now_ts
        if init_baseline:
            entry["last_alerted_at"] = now_ts
        elif (now_ts - last_alerted_at) >= cooldown_seconds:
            recurring_findings.append(item)
            entry["last_alerted_at"] = now_ts
        else:
            suppressed_count += 1
        updated[sig] = entry

    return new_findings, recurring_findings, suppressed_count, updated


async def _collect_host_findings(
    cfg: HostConfig,
    *,
    check_registry: bool,
    include_network: bool,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    triage_coro = server._run_remote(cfg, "triage")
    coros: list[Any] = [triage_coro]
    has_stacks = bool(cfg.allowed_stacks)
    if has_stacks:
        for stack in cfg.allowed_stacks:
            validate_identifier(stack, "stack")
        mode = "registry" if check_registry else "offline"
        timeout_s = server._SSH_BUILD_TIMEOUT_S if check_registry else server._SSH_TIMEOUT_S
        remote_cmd = f"stack-updates {mode} {' '.join(cfg.allowed_stacks)}"
        coros.append(server._run_remote(cfg, remote_cmd, timeout_s=timeout_s))
    if include_network:
        coros.append(server._run_remote(cfg, "network-status"))

    results = await asyncio.gather(*coros, return_exceptions=True)
    idx = 0
    triage_res = results[idx]
    idx += 1
    if isinstance(triage_res, BaseException):
        findings.append(_make_finding("host_unreachable", cfg.name, cfg.tier, "triage", str(triage_res)))
    else:
        findings.extend(_extract_triage_findings(cfg, triage_res))

    if has_stacks:
        stack_res = results[idx]
        idx += 1
        if isinstance(stack_res, BaseException):
            findings.append(
                _make_finding("stack_updates_error", cfg.name, cfg.tier, "stack-updates", str(stack_res))
            )
        else:
            resolved = await server._resolve_no_auth_git_updates(cfg, stack_res)
            findings.extend(_extract_stack_findings(cfg, resolved))

    if include_network:
        net_res = results[idx]
        if isinstance(net_res, BaseException):
            findings.append(
                _make_finding("network_error", cfg.name, cfg.tier, "network-status", str(net_res))
            )
        else:
            findings.extend(_extract_network_findings(cfg, net_res))

    return findings


async def run_check(
    hosts_path: Path,
    *,
    state_file: Path,
    host_names: list[str] | None = None,
    check_registry: bool = False,
    include_network: bool = False,
    cooldown_seconds: int = DEFAULT_COOLDOWN_SECONDS,
    dry_run: bool = False,
    init_baseline: bool = False,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Execute deterministic fleet checks and emit wakeAgent=False when idle."""
    ts = int(now_ts if now_ts is not None else datetime.now(UTC).timestamp())
    try:
        all_hosts = load_hosts(hosts_path)
    except (FileNotFoundError, PolicyError) as exc:
        return {
            "wakeAgent": True,
            "status": "config_error",
            "checked_at": datetime.fromtimestamp(ts, tz=UTC).isoformat(),
            "error": _clean_text(str(exc)),
        }

    if not all_hosts:
        return {"wakeAgent": False}

    if host_names:
        targets: list[HostConfig] = []
        for name in dict.fromkeys(host_names):
            if name not in all_hosts:
                return {
                    "wakeAgent": True,
                    "status": "config_error",
                    "checked_at": datetime.fromtimestamp(ts, tz=UTC).isoformat(),
                    "error": _clean_text(
                        f"Unknown host '{name}'. Configured: {', '.join(sorted(all_hosts))}"
                    ),
                }
            targets.append(all_hosts[name])
    else:
        targets = list(all_hosts.values())

    per_host = await asyncio.gather(
        *(
            _collect_host_findings(
                cfg, check_registry=check_registry, include_network=include_network
            )
            for cfg in targets
        )
    )
    findings = [item for sub in per_host for item in sub]

    prior_state = load_state(state_file, ts)
    new_findings, recurring_findings, suppressed_count, updated_state = evaluate_findings(
        findings,
        prior_state,
        cooldown_seconds=max(1, cooldown_seconds),
        now_ts=ts,
        init_baseline=init_baseline,
    )
    if not dry_run:
        save_state(state_file, updated_state)

    if init_baseline or (not new_findings and not recurring_findings):
        return {"wakeAgent": False}

    return {
        "wakeAgent": True,
        "status": "issues_detected",
        "checked_at": datetime.fromtimestamp(ts, tz=UTC).isoformat(),
        "hosts_checked": [cfg.name for cfg in targets],
        "suppressed_known_count": suppressed_count,
        "new_findings": new_findings[:_MAX_FINDINGS_IN_PAYLOAD],
        "recurring_findings": recurring_findings[:_MAX_FINDINGS_IN_PAYLOAD],
    }


def _default_state_file(hosts_path: Path) -> Path:
    env_state = os.environ.get("INFRA_AGENT_CHECK_STATE", "").strip()
    if env_state:
        return Path(env_state).expanduser()
    return hosts_path.parent / "check_state.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-token infrastructure pre-check gate for scheduled agent crons."
    )
    parser.add_argument(
        "--hosts",
        default=os.environ.get("INFRA_AGENT_HOSTS", "hosts.yaml"),
        help="Path to hosts.yaml (default: INFRA_AGENT_HOSTS or hosts.yaml).",
    )
    parser.add_argument(
        "--host",
        action="append",
        dest="hosts_filter",
        help="Limit checks to specific host alias (repeatable).",
    )
    parser.add_argument(
        "--state-file",
        help="Path to persisted signature state JSON file.",
    )
    parser.add_argument(
        "--cooldown-seconds",
        type=int,
        default=int(os.environ.get("INFRA_AGENT_CHECK_COOLDOWN", str(DEFAULT_COOLDOWN_SECONDS))),
        help="Seconds before re-alerting on an unchanged active finding (default: 21600).",
    )
    parser.add_argument(
        "--check-registry",
        action="store_true",
        help="Include registry manifest checks in stack-updates (slower).",
    )
    parser.add_argument(
        "--network",
        action="store_true",
        help="Include listening sockets (ss -tulpn) in change detection.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Do not persist signature state changes.",
    )
    parser.add_argument(
        "--init-baseline",
        action="store_true",
        help="Record currently active findings/sockets as baseline and emit wakeAgent=false.",
    )
    args = parser.parse_args(argv)

    hosts_path = Path(args.hosts).expanduser()
    state_path = Path(args.state_file).expanduser() if args.state_file else _default_state_file(hosts_path)
    result = asyncio.run(
        run_check(
            hosts_path,
            state_file=state_path,
            host_names=args.hosts_filter,
            check_registry=args.check_registry,
            include_network=args.network,
            cooldown_seconds=args.cooldown_seconds,
            dry_run=args.dry_run,
            init_baseline=args.init_baseline,
        )
    )
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
