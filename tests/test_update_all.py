import shutil
import subprocess
from pathlib import Path

import pytest

BASH = shutil.which("bash") or "/bin/bash"
SCRIPT = Path(__file__).parent.parent / "deploy" / "update-all.sh"

# Fake ssh logs each invocation and optionally fails for a configured host.
FAKE_SSH = """#!/usr/bin/env bash
target="$1"
echo "ssh $*" >> "$FAKE_LOG"
cat >/dev/null
if [[ -n "${FAIL_TARGET:-}" && "$target" == "$FAIL_TARGET" ]]; then
    echo "simulated ssh failure for $target" >&2
    exit 255
fi
"""


@pytest.fixture
def env(tmp_path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    ssh = bindir / "ssh"
    ssh.write_text(FAKE_SSH)
    ssh.chmod(0o755)
    log = tmp_path / "calls.log"
    log.touch()
    return {"tmp": tmp_path, "bin": bindir, "log": log}


def run(env, *args, fail_target: str = ""):
    e = {
        "PATH": f"{env['bin']}:/usr/bin:/bin",
        "FAKE_LOG": str(env["log"]),
        "FAIL_TARGET": fail_target,
    }
    r = subprocess.run([BASH, str(SCRIPT), *args], env=e, capture_output=True, text=True, check=False)
    return r, env["log"].read_text()


def test_positional_targets_succeed(env) -> None:
    r, log = run(env, "admin@host1", "admin@host2")
    assert r.returncode == 0, r.stderr
    assert "[OK] admin@host1" in r.stdout
    assert "[OK] admin@host2" in r.stdout
    assert "Summary: 2/2 succeeded, 0 failed." in r.stdout
    assert "ssh admin@host1" in log
    assert "ssh admin@host2" in log


def test_targets_file_ignores_comments_and_whitespace(env) -> None:
    targets = env["tmp"] / "targets.conf"
    targets.write_text("# managed hosts\n\n  admin@alpha  \nadmin@beta # inline comment\n")
    r, log = run(env, "--targets", str(targets))
    assert r.returncode == 0, r.stderr
    assert "[OK] admin@alpha" in r.stdout
    assert "[OK] admin@beta" in r.stdout
    assert "ssh admin@alpha" in log
    assert "ssh admin@beta" in log


def test_dry_run_makes_no_ssh_calls(env) -> None:
    r, log = run(env, "--dry-run", "admin@host1", "admin@host2")
    assert r.returncode == 0, r.stderr
    assert log == ""
    assert "[DRY-RUN]" in r.stdout
    assert "admin@host1" in r.stdout
    assert "admin@host2" in r.stdout
    assert "Dry run complete: 2 target(s) validated." in r.stdout


def test_partial_failure_continues_and_exits_nonzero(env) -> None:
    r, log = run(env, "admin@host1", "admin@bad", "admin@host2", fail_target="admin@bad")
    assert r.returncode == 1
    assert "[OK] admin@host1" in r.stdout
    assert "[FAIL] admin@bad" in r.stderr
    assert "[OK] admin@host2" in r.stdout
    assert "Summary: 2/3 succeeded, 1 failed." in r.stdout
    assert "ssh admin@host2" in log


@pytest.mark.parametrize(
    "bad_target",
    [
        "-oProxyCommand=evil",
        "admin@host;id",
        "admin@host with space",
        "@host",
        "admin@",
    ],
)
def test_invalid_target_fails_closed_before_ssh(env, bad_target: str) -> None:
    r, log = run(env, "admin@good", bad_target)
    assert r.returncode != 0
    assert log == ""


def test_no_targets_fails_closed(env) -> None:
    r, log = run(env)
    assert r.returncode != 0
    assert "no targets specified" in r.stderr
    assert log == ""


def test_missing_targets_file_fails_closed(env) -> None:
    r, log = run(env, "--targets", str(env["tmp"] / "missing.conf"))
    assert r.returncode != 0
    assert "targets file not found" in r.stderr
    assert log == ""


def test_readonly_requires_setup_user(env) -> None:
    r, log = run(env, "--readonly", "admin@host1")
    assert r.returncode != 0
    assert "--readonly requires --setup-user" in r.stderr
    assert log == ""
