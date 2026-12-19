"""Regression tests for infra_agent_mcp.parsers."""

from __future__ import annotations

from infra_agent_mcp.parsers import parse_triage_output


def test_parse_triage_ignores_multiline_systemctl_unicode_legend() -> None:
    raw = (
        "=== FAILED CONTAINERS (restarting/exited) ===\n"
        "=== UNHEALTHY CONTAINERS ===\n"
        "=== RUNNING CONTAINERS ===\n"
        "running: 0 containers (pass verbose=True to list)\n"
        "=== FAILED SYSTEMD UNITS ===\n"
        "UNIT             LOAD   ACTIVE SUB    DESCRIPTION\n"
        "openipmi.service loaded failed failed LSB: OpenIPMI Driver init script\n"
        "\n"
        "Legend: LOAD   → Reflects whether the unit definition was properly loaded.\n"
        "        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.\n"
        "        SUB    → The low-level unit activation state, values depend on unit type.\n"
        "\n"
        "1 loaded units listed.\n"
        "=== FAILED TIMERS ===\n"
        "Legend: LOAD   → Reflects whether the unit definition was properly loaded.\n"
        "        ACTIVE → The high-level unit activation state, i.e. generalization of SUB.\n"
        "        SUB    → The low-level unit activation state, values depend on unit type.\n"
        "0 loaded units listed.\n"
        "=== RECENT OOM KILLS (24h) ===\n"
        "-- No entries --\n"
    )
    summary = parse_triage_output(raw)
    assert summary.failed_units == (
        "openipmi.service loaded failed failed LSB: OpenIPMI Driver init script",
    )
    assert summary.failed_timers == ()
    assert not summary.is_healthy


def test_parse_triage_ignores_legacy_ascii_systemctl_legends() -> None:
    raw = (
        "=== FAILED SYSTEMD UNITS ===\n"
        "UNIT LOAD ACTIVE SUB DESCRIPTION\n"
        "LOAD   = Reflects whether the unit definition was properly loaded.\n"
        "ACTIVE = The high-level unit activation state.\n"
        "SUB    = The low-level unit activation state.\n"
        "Legend: LOAD   -> Reflects whether the unit definition was properly loaded.\n"
        "ACTIVE -> The high-level unit activation state.\n"
        "SUB    -> The low-level unit activation state.\n"
        "To show all installed unit files use 'systemctl list-unit-files'.\n"
        "0 loaded units listed.\n"
        "=== FAILED TIMERS ===\n"
        "=== RECENT OOM KILLS (24h) ===\n"
        "-- No entries --\n"
    )
    summary = parse_triage_output(raw)
    assert summary.failed_units == ()
    assert summary.failed_timers == ()
    assert summary.is_healthy
