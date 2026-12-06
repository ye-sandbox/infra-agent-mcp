"""Tests for local JSONL audit logging and summary aggregation."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from infra_agent_mcp.audit import (
    record_audit_event,
    resolve_audit_log_path,
    summarize_audit,
)


def test_resolve_audit_log_path(monkeypatch, tmp_path):
    hosts_cfg = tmp_path / "hosts.yaml"
    monkeypatch.delenv("INFRA_AGENT_AUDIT_LOG", raising=False)
    assert resolve_audit_log_path(hosts_cfg) == tmp_path / "audit.jsonl"

    monkeypatch.setenv("INFRA_AGENT_AUDIT_LOG", str(tmp_path / "custom.jsonl"))
    assert resolve_audit_log_path(hosts_cfg) == tmp_path / "custom.jsonl"

    for disabled in ("0", "off", "false", "NONE", "disabled"):
        monkeypatch.setenv("INFRA_AGENT_AUDIT_LOG", disabled)
        assert resolve_audit_log_path(hosts_cfg) is None


def test_record_and_summarize_audit(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    record_audit_event(
        log_path, tool="host_vitals", host="worker", status="ok", duration_ms=120, output_chars=450
    )
    record_audit_event(
        log_path, tool="host_vitals", host="worker", status="ok", duration_ms=80, output_chars=350
    )
    record_audit_event(
        log_path, tool="stack_apply", host="core", status="denied", duration_ms=2, output_chars=0
    )

    summary = summarize_audit(log_path)
    assert "total=3\tok=2\tdenied=1\terror=0\toutput_chars=800" in summary
    assert "host_vitals\t2\t2\t0\t0\t100\t800" in summary
    assert "stack_apply\t1\t0\t1\t0\t2\t0" in summary
    assert "worker\t2\t2\t0\t0" in summary
    assert "core\t1\t0\t1\t0" in summary

    filtered = summarize_audit(log_path, host="core")
    assert "total=1\tok=0\tdenied=1\terror=0\toutput_chars=0" in filtered
    assert "worker" not in filtered


def test_summarize_audit_filters_old_and_malformed_lines(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    old_ts = (datetime.now(UTC) - timedelta(hours=200)).isoformat(timespec="seconds")
    fresh_ts = datetime.now(UTC).isoformat(timespec="seconds")
    log_path.write_text(
        "\n".join(
            [
                "not-json",
                json.dumps({"ts": old_ts, "tool": "old_tool", "host": "h1", "status": "ok"}),
                json.dumps(
                    {
                        "ts": fresh_ts,
                        "tool": "service_triage",
                        "host": "h1",
                        "status": "ok",
                        "duration_ms": 50,
                        "output_chars": 120,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    summary = summarize_audit(log_path, since_hours=24)
    assert "old_tool" not in summary
    assert "service_triage\t1\t1\t0\t0\t50\t120" in summary


def test_summarize_audit_disabled_or_missing(tmp_path):
    assert "disabled" in summarize_audit(None)
    assert "No audit events recorded yet" in summarize_audit(tmp_path / "missing.jsonl")


def test_record_audit_event_ignores_os_errors(tmp_path):
    # Point log_path at an existing directory so open() raises IsADirectoryError (OSError).
    record_audit_event(
        tmp_path, tool="host_vitals", host="worker", status="ok", duration_ms=10, output_chars=5
    )
