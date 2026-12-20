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
    assert r.returncode != 0 and "requires --setup-user or --ca-pubkey" in r.stderr


def test_ca_pubkey_standalone_and_readonly(env) -> None:
    ca_file = keyfile(env, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItestca openbao-ca\n")
    r, log = run(env, "admin@h", "--ca-pubkey", ca_file, "--readonly")
    assert r.returncode == 0, r.stderr
    assert "ssh admin@h sudo bash -s" in log
    assert "TrustedUserCAKeys /etc/ssh/openbao_user_ca.pub" in log
    assert "AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u" in log
    assert "/etc/ssh/auth_principals/ai-agent" in log
    assert "sshd -t" in log
    assert "AAAAC3NzaC1lZDI1NTE5AAAAItestca" in log
    assert "READONLY=1" in log
    assert "authorized_keys" not in log or 'if [[ -n "$KEY" ]]; then' in log


def test_bad_ca_pubkey_rejected_before_any_ssh(env) -> None:
    bad_ca = keyfile(env, "not-a-valid-ca-key\n")
    r, log = run(env, "admin@h", "--ca-pubkey", bad_ca)
    assert r.returncode != 0
    assert log == ""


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


def test_roots_repos_and_deploy_key(env) -> None:
    roots = env["tmp"] / "roots.conf"
    roots.write_text("apps=/opt/stacks\n")
    repos = env["tmp"] / "repos.conf"
    repos.write_text("git@github.com:org/\n")
    deploy_key = env["tmp"] / "deploy_key"
    deploy_key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n")

    r, log = run(
        env,
        "admin@h",
        "--roots",
        str(roots),
        "--repos",
        str(repos),
        "--deploy-key",
        str(deploy_key),
    )
    assert r.returncode == 0, r.stderr
    assert "install -m 0644 -o root -g root /dev/stdin '/etc/infra-agent-ctl/roots.conf'" in log
    assert "apps=/opt/stacks" in log
    assert "install -m 0644 -o root -g root /dev/stdin '/etc/infra-agent-ctl/repos.conf'" in log
    assert "git@github.com:org/" in log
    assert "install -m 0600 -o root -g root /dev/stdin '/etc/infra-agent-ctl/git_deploy_key'" in log
    assert "BEGIN OPENSSH PRIVATE KEY" in log


@pytest.mark.parametrize(
    ("flag", "filename"),
    [
        ("--roots", "missing-roots.conf"),
        ("--repos", "missing-repos.conf"),
        ("--deploy-key", "missing-deploy.key"),
    ],
)
def test_missing_optional_files_fail_before_ssh(env, flag, filename) -> None:
    r, log = run(env, "admin@h", flag, str(env["tmp"] / filename))
    assert r.returncode != 0
    assert "not found" in r.stderr
    assert log == ""


def test_empty_deploy_key_fails_before_ssh(env) -> None:
    empty_key = env["tmp"] / "empty.key"
    empty_key.write_text("")
    r, log = run(env, "admin@h", "--deploy-key", str(empty_key))
    assert r.returncode != 0
    assert "empty" in r.stderr
    assert log == ""


@pytest.mark.parametrize("flag", ["--roots", "--repos", "--deploy-key", "--setup-user"])
def test_flag_missing_argument_fails_before_ssh(env, flag) -> None:
    r, log = run(env, "admin@h", flag)
    assert r.returncode != 0
    assert "Usage:" in r.stderr
    assert log == ""
