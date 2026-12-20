"""Cross-boundary contract parity tests between Python policy and remote Bash dispatcher."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

from infra_agent_mcp import policy

BASH = shutil.which("bash") or "/bin/bash"
CTL_PATH = Path(__file__).parent.parent / "remote" / "infra-agent-ctl"
CTL_TEXT = CTL_PATH.read_text(encoding="utf-8")

# Extract the function/constant prelude before SSH_ORIGINAL_COMMAND dispatch so tests
# can invoke remote Bash validators directly with exact runtime semantics.
_CTL_DISPATCH_MARKER = 'raw_cmd="${SSH_ORIGINAL_COMMAND:-}"'
assert _CTL_DISPATCH_MARKER in CTL_TEXT
_CTL_PRELUDE = CTL_TEXT.split(_CTL_DISPATCH_MARKER, 1)[0]


def _run_bash_validator(func_name: str, arg: str) -> bool:
    """Execute a Bash validator function from remote/infra-agent-ctl; return True if accepted."""
    script = f"{_CTL_PRELUDE}\n{func_name} \"$1\"\n"
    proc = subprocess.run(
        [BASH, "-c", script, "_", arg],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def _python_accepts(fn, *args) -> bool:
    """Run a Python validator and return True iff it does not raise PolicyError."""
    try:
        fn(*args)
        return True
    except policy.PolicyError:
        return False


def _bash_int_var(name: str) -> int:
    match = re.search(rf"^{re.escape(name)}=([0-9]+)$", CTL_TEXT, re.MULTILINE)
    assert match is not None, f"{name} not found in {CTL_PATH}"
    return int(match.group(1))


def test_byte_cap_constants_parity() -> None:
    expected_caps = {
        "PVE_NOTES_MAX_BYTES": (policy._PVE_NOTES_MAX_BYTES, 16_384),
        "COMPOSE_YAML_MAX_BYTES": (policy._COMPOSE_YAML_MAX_BYTES, 65_536),
        "GIT_BUNDLE_MAX_BYTES": (policy._GIT_BUNDLE_MAX_BYTES, 52_428_800),
        "ENV_FILE_MAX_BYTES": (policy._ENV_FILE_MAX_BYTES, 65_536),
        "DOCKER_AUTH_MAX_BYTES": (policy._DOCKER_AUTH_MAX_BYTES, 16_384),
        "HOST_EXEC_MAX_BYTES": (policy._HOST_EXEC_MAX_BYTES, 16_384),
        "HOST_EXEC_TIMEOUT_MAX": (policy._HOST_EXEC_TIMEOUT_MAX, 180),
        "MAX_COMPOSE_SERVICES": (policy._MAX_COMPOSE_SERVICES, 32),
        "MAX_STORED_JOBS": (policy._MAX_STORED_JOBS, 50),
    }
    for bash_name, (py_val, canonical) in expected_caps.items():
        bash_val = _bash_int_var(bash_name)
        assert py_val == canonical, f"Python {bash_name} drifted from {canonical}"
        assert bash_val == py_val, f"Bash {bash_name}={bash_val} != Python {py_val}"


def test_vmid_and_snapshot_gc_bounds_parity() -> None:
    assert policy._VMID_MIN == 100
    assert policy._VMID_MAX == 999_999_999
    assert "(( ${#val} > 9 )) || (( 10#$val < 100 ))" in CTL_TEXT

    assert policy._SNAPSHOT_GC_KEEP_MIN == 1
    assert policy._SNAPSHOT_GC_KEEP_MAX == 50
    assert "(( ${#keep} > 2 )) || (( 10#$keep < 1 || 10#$keep > 50 ))" in CTL_TEXT


def test_regex_patterns_parity_in_source() -> None:
    assert policy._IDENT_RE.pattern == r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$"
    assert r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$" in CTL_TEXT
    assert '*..*' in CTL_TEXT

    assert policy._SNAPSHOT_NAME_RE.pattern == r"^[a-zA-Z][a-zA-Z0-9_-]{1,39}$"
    assert r"^[a-zA-Z][a-zA-Z0-9_-]{1,39}$" in CTL_TEXT

    assert policy._LOG_SINCE_RE.pattern == r"^[0-9]{1,4}[smhd]$"
    assert r"^[0-9]{1,4}[smhd]$" in CTL_TEXT

    assert policy._LOG_GREP_RE.pattern == r"^[a-zA-Z0-9._:/-]+$"
    assert r"^[a-zA-Z0-9._:/-]+$" in CTL_TEXT

    assert policy._VACUUM_TIME_RE.pattern == r"^[1-9][0-9]{0,3}[hdw]$"
    assert r"^[1-9][0-9]{0,3}[hdw]$" in CTL_TEXT

    assert policy._VACUUM_SIZE_RE.pattern == r"^[1-9][0-9]{0,5}[MG]$"
    assert r"^[1-9][0-9]{0,5}[MG]$" in CTL_TEXT

    assert policy._ENV_KEY_RE.pattern == r"^[A-Za-z_][A-Za-z0-9_]*$"
    assert r"^[A-Za-z_][A-Za-z0-9_]*$" in CTL_TEXT

    assert policy._JOB_ID_RE.pattern == r"^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$"
    assert r"^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$" in CTL_TEXT


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("job-20261220T175000Z-a1b2c3", True),
        ("abcdef12", True),
        ("a" * 64, True),
        ("a" * 65, False),
        ("abc1234", False),
        ("-job12345", False),
        ("job.12345", False),
        ("job/12345", False),
        ("job..1234", False),
        ("job 12345", False),
        ("", False),
    ],
)
def test_validate_job_id_parity(value: str, expected: bool) -> None:
    assert _python_accepts(policy.validate_job_id, value) is expected
    assert _run_bash_validator("validate_job_id", value) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("app", True),
        ("a.b", True),
        ("my_stack-1", True),
        ("0host", True),
        ("", False),
        ("-flag", False),
        (".hidden", False),
        ("_leading", False),
        ("a..b", False),
        ("../etc", False),
        ("app/sub", False),
        ("app;id", False),
        ("app name", False),
    ],
)
def test_validate_identifier_parity(value: str, expected: bool) -> None:
    assert _python_accepts(policy.validate_identifier, value, "ident") is expected
    assert _run_bash_validator("validate_ident", value) is expected


@pytest.mark.parametrize(
    ("vmid", "expected"),
    [
        (-1, False),
        (0, False),
        (99, False),
        (100, True),
        (101, True),
        (999_999_999, True),
        (1_000_000_000, False),
    ],
)
def test_validate_vmid_parity(vmid: int, expected: bool) -> None:
    assert _python_accepts(policy.validate_vmid, vmid) is expected
    assert _run_bash_validator("validate_vmid", str(vmid)) is expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("a1", True),
        ("agent-1", True),
        ("agent-20261216-1200", True),
        ("a" * 40, True),
        ("a" * 41, False),
        ("a", False),
        ("", False),
        ("-agent", False),
        ("1snap", False),
        ("agent.1", False),
        ("agent 1", False),
    ],
)
def test_validate_snapshot_name_parity(name: str, expected: bool) -> None:
    assert _python_accepts(policy.validate_snapshot_name, name) is expected
    assert _run_bash_validator("validate_snapshot_name", name) is expected


def test_snapshot_agent_prefix_parity(tmp_path: Path) -> None:
    host = policy.HostConfig(
        name="pve1",
        ssh_host="pve1",
        tier="operational",
        allowed_vmids=(100,),
    )
    # Python policy enforces agent- on create & delete, allows any valid name on rollback.
    assert _python_accepts(policy.check_pve_snapshot_action, host, 100, "create", "agent-pre", False)
    assert not _python_accepts(policy.check_pve_snapshot_action, host, 100, "create", "manual1", False)
    assert _python_accepts(policy.check_pve_snapshot_action, host, 100, "delete", "agent-pre", True)
    assert not _python_accepts(policy.check_pve_snapshot_action, host, 100, "delete", "manual1", True)
    assert _python_accepts(policy.check_pve_snapshot_action, host, 100, "rollback", "manual1", True)

    # Remote dispatcher enforces the same agent- prefix rules independently.
    conf = tmp_path / "etc"
    conf.mkdir()
    (conf / "vmids.conf").write_text("100\n", encoding="utf-8")
    ctl = tmp_path / "ctl"
    ctl.write_text(CTL_TEXT.replace("/etc/infra-agent-ctl", str(conf)), encoding="utf-8")
    ctl.chmod(0o755)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for tool in ("qm", "logger"):
        bin_path = bindir / tool
        bin_path.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        bin_path.chmod(0o755)

    def run_ctl(cmd: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [BASH, str(ctl)],
            env={"PATH": f"{bindir}:/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": cmd, "USER": "t"},
            capture_output=True,
            text=True,
            check=False,
        )

    assert run_ctl("pve-snapshot 100 create agent-pre").returncode == 0
    assert run_ctl("pve-snapshot 100 create manual1").returncode != 0
    assert run_ctl("pve-snapshot 100 delete agent-pre").returncode == 0
    assert run_ctl("pve-snapshot 100 delete manual1").returncode != 0
    assert run_ctl("pve-snapshot 100 rollback manual1").returncode == 0

    # pve-snapshot-gc keep bounds (1..50) parity
    assert _python_accepts(policy.check_pve_snapshot_gc, host, 100, 1, True)
    assert _python_accepts(policy.check_pve_snapshot_gc, host, 100, 50, True)
    assert not _python_accepts(policy.check_pve_snapshot_gc, host, 100, 0, True)
    assert not _python_accepts(policy.check_pve_snapshot_gc, host, 100, 51, True)

    assert run_ctl("pve-snapshot-gc 100 1").returncode == 0
    assert run_ctl("pve-snapshot-gc 100 50").returncode == 0
    assert run_ctl("pve-snapshot-gc 100 0").returncode != 0
    assert run_ctl("pve-snapshot-gc 100 51").returncode != 0


@pytest.mark.parametrize(
    ("since", "expected"),
    [
        ("1s", True),
        ("15m", True),
        ("24h", True),
        ("9999d", True),
        ("0m", False),
        ("0000h", False),
        ("10000h", False),
        ("-5m", False),
        ("1w", False),
        ("15", False),
        ("m", False),
        ("15m;id", False),
    ],
)
def test_validate_since_parity(since: str, expected: bool) -> None:
    assert _python_accepts(policy.validate_since, since) is expected
    assert _run_bash_validator("validate_since", since) is expected


@pytest.mark.parametrize(
    ("grep", "expected"),
    [
        ("ERROR", True),
        ("timeout_504", True),
        ("10.0.0.1:8080/api", True),
        ("a" * 64, True),
        ("a" * 65, False),
        ("-i", False),
        ("-e", False),
        ("foo bar", False),
        ("foo|bar", False),
        ("foo$bar", False),
        ("foo;id", False),
    ],
)
def test_validate_log_grep_parity(grep: str, expected: bool) -> None:
    assert _python_accepts(policy.validate_log_grep, grep) is expected
    assert _run_bash_validator("validate_log_grep", grep) is expected


@pytest.mark.parametrize(
    ("vacuum_time", "expected"),
    [
        ("1h", True),
        ("8760h", True),
        ("8761h", False),
        ("0h", False),
        ("01h", False),
        ("1d", True),
        ("365d", True),
        ("366d", False),
        ("1w", True),
        ("52w", True),
        ("53w", False),
        ("1m", False),
        ("1y", False),
        ("-1d", False),
    ],
)
def test_validate_vacuum_time_parity(vacuum_time: str, expected: bool) -> None:
    assert _python_accepts(policy.validate_vacuum_time, vacuum_time) is expected
    assert _run_bash_validator("validate_vacuum_time", vacuum_time) is expected


@pytest.mark.parametrize(
    ("vacuum_size", "expected"),
    [
        ("10M", True),
        ("9M", False),
        ("102400M", True),
        ("102401M", False),
        ("1G", True),
        ("100G", True),
        ("101G", False),
        ("0G", False),
        ("01G", False),
        ("500K", False),
        ("1T", False),
        ("-10M", False),
    ],
)
def test_validate_vacuum_size_parity(vacuum_size: str, expected: bool) -> None:
    assert _python_accepts(policy.validate_vacuum_size, vacuum_size) is expected
    assert _run_bash_validator("validate_vacuum_size", vacuum_size) is expected
