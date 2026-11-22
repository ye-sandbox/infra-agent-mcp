import shutil
import subprocess
from pathlib import Path

import pytest

BASH = shutil.which("bash") or "/bin/bash"
SCRIPT = Path(__file__).parent.parent / "deploy" / "install-remote.sh"
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItestkey mcp-agent"

# Fake ssh records its args and stdin so no real host is contacted.
FAKE_SSH = """#!/usr/bin/env bash
echo "ssh $*" >> "$FAKE_LOG"
cat >> "$FAKE_LOG"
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


def run(env, *args):
    e = {"PATH": f"{env['bin']}:/usr/bin:/bin", "FAKE_LOG": str(env["log"])}
    r = subprocess.run([BASH, str(SCRIPT), *args], env=e, capture_output=True, text=True, check=False)
    return r, env["log"].read_text()


def keyfile(env, content=KEY + "\n"):
    p = env["tmp"] / "k.pub"
    p.write_text(content)
    return str(p)


def test_setup_user_payload(env) -> None:
    r, log = run(env, "admin@h", "--setup-user", keyfile(env))
    assert r.returncode == 0, r.stderr
    assert "ssh admin@h sudo bash -s" in log
    assert "id ai-agent >/dev/null 2>&1 || useradd" in log
    assert "visudo -cf" in log
    assert "no-port-forwarding" in log and "AAAAC3NzaC1lZDI1NTE5AAAAItestkey" in log
    assert "READONLY=0" in log
    assert "rm -f /etc/infra-agent-ctl/mode" in log
    assert "usermod" not in log
    assert "group docker" not in log


def test_readonly_flag(env) -> None:
    r, log = run(env, "admin@h", "--setup-user", keyfile(env), "--readonly")
    assert r.returncode == 0, r.stderr
    assert "READONLY=1" in log


def test_readonly_requires_setup_user(env) -> None:
    r, _ = run(env, "admin@h", "--readonly")
    assert r.returncode != 0 and "requires --setup-user" in r.stderr


@pytest.mark.parametrize(
    "content",
    [
        'command="evil" ' + KEY + "\n",
        KEY + "\n" + KEY + "\n",
        "not-a-key\n",
        KEY.replace(" mcp-agent", ' x"\nfoo') + "\n",
    ],
)
def test_bad_key_rejected_before_any_ssh(env, content) -> None:
    r, log = run(env, "admin@h", "--setup-user", keyfile(env, content))
    assert r.returncode != 0
    assert log == ""


def test_missing_key_file(env) -> None:
    r, log = run(env, "admin@h", "--setup-user", str(env["tmp"] / "nope.pub"))
    assert r.returncode != 0 and "not found" in r.stderr and log == ""
