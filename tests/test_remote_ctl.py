import os
import shutil
import subprocess
from pathlib import Path

import pytest

BASH = shutil.which("bash") or "/bin/bash"
CTL = Path(__file__).parent.parent / "remote" / "infra-agent-ctl"

FAKE_BIN = """#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "$FAKE_LOG"
"""


@pytest.fixture
def env(tmp_path):
    conf = tmp_path / "etc"
    conf.mkdir()
    stack_dir = tmp_path / "stacks" / "app"
    stack_dir.mkdir(parents=True)
    (conf / "stacks.conf").write_text(f"app={stack_dir}\na.b={stack_dir}\n")
    script = tmp_path / "ctl"
    jobs_dir = tmp_path / "jobs"
    script.write_text(
        CTL.read_text()
        .replace("/etc/infra-agent-ctl", str(conf))
        .replace("/var/lib/infra-agent-ctl/jobs", str(jobs_dir))
    )
    script.chmod(0o755)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in ("docker", "systemctl", "journalctl", "logger", "uptime", "free", "df", "nproc"):
        p = bindir / name
        p.write_text(FAKE_BIN)
        p.chmod(0o755)
    log = tmp_path / "calls.log"
    log.touch()
    return {"script": script, "bin": bindir, "log": log, "conf": conf, "jobs": jobs_dir}


def call(env, command, path_tail="/usr/bin:/bin"):
    e = {
        "PATH": f"{env['bin']}:{path_tail}",
        "FAKE_LOG": str(env["log"]),
        "USER": "tester",
    }
    if command is not None:
        e["SSH_ORIGINAL_COMMAND"] = command
    r = subprocess.run([BASH, str(env["script"])], env=e, capture_output=True, text=True, check=False)
    return r, env["log"].read_text()


def test_no_command_is_denied(env) -> None:
    r, _ = call(env, None)
    assert r.returncode != 0 and "interactive shell disabled" in r.stderr


def test_unknown_command(env) -> None:
    r, _ = call(env, "rm -rf /")
    assert r.returncode != 0 and "unknown command" in r.stderr


def test_audit_logging(env) -> None:
    _, log = call(env, "vitals")
    assert "logger -t infra-agent-ctl" in log


def test_vitals_includes_nproc_and_docker_df(env) -> None:
    r, log = call(env, "vitals")
    assert r.returncode == 0
    assert "nproc" in log or "cpus:" in r.stdout
    assert "docker system df" in log


def test_triage_separates_unhealthy_query(env) -> None:
    r, log = call(env, "triage")
    assert r.returncode == 0
    docker = [line for line in log.splitlines() if line.startswith("docker ps")]
    assert len(docker) == 3
    assert any("health=unhealthy" in line and "status=" not in line for line in docker)
    assert all(not ("health=unhealthy" in line and "status=" in line) for line in docker)
    assert "table " not in log
    assert "running:" in r.stdout


def test_triage_verbose_lists_running_without_image(env) -> None:
    r, log = call(env, "triage verbose")
    assert r.returncode == 0
    assert "docker ps --format {{.Names}}\\t{{.Status}}" in log
    assert "{{.Image}}" not in log
    assert "table " not in log


def test_triage_rejects_bad_args(env) -> None:
    r, _ = call(env, "triage extra")
    assert r.returncode != 0 and "usage" in r.stderr


@pytest.mark.parametrize("bad", ["-rf", "a..b", "a;b", ".x", "a/b"])
def test_docker_logs_rejects_bad_identifiers(env, bad) -> None:
    r, log = call(env, f"docker-logs {bad} 10")
    assert r.returncode != 0 and "docker logs" not in log


def test_docker_logs_ok_and_bounds(env) -> None:
    r, log = call(env, "docker-logs web 10")
    assert r.returncode == 0 and "docker logs --tail 10 --timestamps web" in log
    r, _ = call(env, "docker-logs web 501")
    assert r.returncode != 0


def test_journal(env) -> None:
    r, log = call(env, "journal docker 20")
    assert r.returncode == 0 and "journalctl -u docker -n 20" in log


def test_stack_lookup_is_literal(env) -> None:
    r, _ = call(env, "stack-plan axb")
    assert r.returncode != 0 and "not in allowlist" in r.stderr
    r, _ = call(env, "stack-plan a.b")
    assert r.returncode == 0


def test_stack_logs(env) -> None:
    r, log = call(env, "stack-logs app 30")
    assert r.returncode == 0
    assert "docker compose logs --tail 30 --timestamps --no-color" in log


def test_log_filters_docker_journal_and_stack(env) -> None:
    (env["bin"] / "docker").write_text(
        "#!/usr/bin/env bash\n"
        'echo "docker $*" >> "$FAKE_LOG"\n'
        'if [[ "$1" == "logs" && "$*" == *"missing"* ]]; then echo "No such container" >&2; exit 1; fi\n'
        'echo "2026-12-06T12:00:00Z INFO healthcheck ok"\n'
        'echo "2026-12-06T12:01:00Z ERROR upstream timeout 502"\n'
    )
    (env["bin"] / "journalctl").write_text(
        "#!/usr/bin/env bash\n"
        'echo "journalctl $*" >> "$FAKE_LOG"\n'
        'echo "INFO started"\n'
        'echo "CRITICAL disk full"\n'
    )

    r, log = call(env, "docker-logs web 50 since=1h errors=1 grep=502")
    assert r.returncode == 0
    assert "docker logs --tail 50 --timestamps --since 1h web" in log
    assert "ERROR upstream timeout 502" in r.stdout
    assert "INFO healthcheck" not in r.stdout

    # Zero matching lines returns friendly notice without failing.
    r, _ = call(env, "docker-logs web 50 grep=NOMATCH")
    assert r.returncode == 0
    assert "(no matching log lines)" in r.stdout

    # Failing docker command still fails even when errors=1 / grep is set.
    r, _ = call(env, "docker-logs missing 50 errors=1")
    assert r.returncode != 0

    r, log = call(env, "journal docker 20 since=15m errors=1")
    assert r.returncode == 0
    assert "journalctl -u docker -n 20 --no-pager --since 15 minutes ago" in log
    assert "CRITICAL disk full" in r.stdout
    assert "INFO started" not in r.stdout

    r, log = call(env, "stack-logs app 40 since=2d grep=timeout")
    assert r.returncode == 0
    assert "docker compose logs --tail 40 --timestamps --no-color --since 2d" in log
    assert "ERROR upstream timeout 502" in r.stdout

    for bad_cmd in (
        "docker-logs web 10 since=0h",
        "docker-logs web 10 grep=-e",
        "docker-logs web 10 unknown=1",
    ):
        r, _ = call(env, bad_cmd)
        assert r.returncode != 0


def test_stack_apply_and_readonly_mode(env) -> None:
    r, log = call(env, "stack-apply app restart")
    assert r.returncode == 0 and "docker compose restart" in log
    (env["conf"] / "mode").write_text("readonly\n")
    r, _ = call(env, "stack-apply app up")
    assert r.returncode != 0 and "readonly" in r.stderr
    r, _ = call(env, "unit-restart docker")
    assert r.returncode != 0 and "readonly" in r.stderr
    r, _ = call(env, "stack-plan app")
    assert r.returncode == 0


def test_stack_apply_pull_up_order(env) -> None:
    r, log = call(env, "stack-apply app pull-up")
    assert r.returncode == 0
    order = [line for line in log.splitlines() if line.startswith("docker compose")]
    assert order[:3] == ["docker compose config --quiet", "docker compose pull", "docker compose up -d"]


def test_stack_apply_pull_up_stops_on_failed_pull(env) -> None:
    (env["bin"] / "docker").write_text(
        '#!/usr/bin/env bash\necho "docker $*" >> "$FAKE_LOG"\n[[ "$2" == "pull" ]] && exit 1\nexit 0\n'
    )
    r, log = call(env, "stack-apply app pull-up")
    assert r.returncode != 0 and "compose up" not in log


def test_stack_apply_pull_up_with_auth_ephemeral(env) -> None:
    (env["bin"] / "docker").write_text(
        '#!/usr/bin/env bash\n'
        'echo "docker $* DOCKER_CONFIG=${DOCKER_CONFIG:-unset}" >> "$FAKE_LOG"\n'
        'if [[ "$2" == "pull" ]]; then\n'
        '    test -n "${DOCKER_CONFIG:-}" && test -f "${DOCKER_CONFIG}/config.json"\n'
        '    cat "${DOCKER_CONFIG}/config.json" >> "$FAKE_LOG"\n'
        '    echo "" >> "$FAKE_LOG"\n'
        '    echo "PULL_CFG=${DOCKER_CONFIG}"\n'
        'fi\n'
        'exit 0\n'
    )
    auth_json = '{"auths":{"ghcr.io":{"auth":"dXNlcjp0b2tlbg=="}}}'
    e = {
        "PATH": f"{env['bin']}:/usr/bin:/bin",
        "FAKE_LOG": str(env["log"]),
        "USER": "tester",
        "SSH_ORIGINAL_COMMAND": "stack-apply app pull-up with-auth",
    }
    r = subprocess.run(
        [BASH, str(env["script"])],
        env=e,
        input=auth_json.encode("utf-8"),
        capture_output=True,
        check=False,
    )
    assert r.returncode == 0, r.stderr.decode("utf-8", errors="replace")
    stdout_text = r.stdout.decode("utf-8", errors="replace")
    pull_cfg_line = [line for line in stdout_text.splitlines() if line.startswith("PULL_CFG=")][0]
    pull_cfg_dir = pull_cfg_line.split("=", 1)[1]
    assert not os.path.exists(pull_cfg_dir)

    log = env["log"].read_text()
    assert f"docker compose pull DOCKER_CONFIG={pull_cfg_dir}" in log
    assert "docker compose up -d DOCKER_CONFIG=unset" in log
    assert auth_json in log

    # Empty, NUL, oversized payloads, and non-pull actions with `with-auth` fail closed.
    r_empty = subprocess.run(
        [BASH, str(env["script"])], env=e, input=b"", capture_output=True, check=False
    )
    assert r_empty.returncode != 0 and "empty" in r_empty.stderr.decode("utf-8", errors="replace")

    r_nul = subprocess.run(
        [BASH, str(env["script"])], env=e, input=b'{"a":\x00}', capture_output=True, check=False
    )
    assert r_nul.returncode != 0 and "NUL" in r_nul.stderr.decode("utf-8", errors="replace")

    r_big = subprocess.run(
        [BASH, str(env["script"])], env=e, input=b"x" * 16385, capture_output=True, check=False
    )
    assert r_big.returncode != 0 and "exceeds" in r_big.stderr.decode("utf-8", errors="replace")

    e_up = {**e, "SSH_ORIGINAL_COMMAND": "stack-apply app up with-auth"}
    r_up = subprocess.run(
        [BASH, str(env["script"])],
        env=e_up,
        input=auth_json.encode("utf-8"),
        capture_output=True,
        check=False,
    )
    assert r_up.returncode != 0 and "only supported for pull" in r_up.stderr.decode("utf-8", errors="replace")


def test_docker_prune_scope_and_readonly(env) -> None:
    r, log = call(env, "docker-prune")
    assert r.returncode == 0
    assert "docker image prune -f" in log and "docker builder prune -f" in log
    docker_lines = [line for line in log.splitlines() if line.startswith("docker ")]
    assert docker_lines == ["docker image prune -f", "docker builder prune -f"]
    r, _ = call(env, "docker-prune -a")
    assert r.returncode != 0 and "usage" in r.stderr
    (env["conf"] / "mode").write_text("readonly\n")
    r, _ = call(env, "docker-prune")
    assert r.returncode != 0 and "readonly" in r.stderr


def test_journal_vacuum_scope_validation_and_readonly(env) -> None:
    r, log = call(env, "journal-vacuum time=7d")
    assert r.returncode == 0
    assert "journalctl --vacuum-time=7d" in log

    r, log = call(env, "journal-vacuum size=500M")
    assert r.returncode == 0
    assert "journalctl --vacuum-size=500M" in log

    r, log = call(env, "journal-vacuum time=14d size=1G")
    assert r.returncode == 0
    assert "journalctl --vacuum-time=14d --vacuum-size=1G" in log

    for bad_cmd, err in (
        ("journal-vacuum", "usage"),
        ("journal-vacuum time=1s", "invalid vacuum time"),
        ("journal-vacuum time=0d", "invalid vacuum time"),
        ("journal-vacuum time=366d", "invalid vacuum time"),
        ("journal-vacuum size=9M", "invalid vacuum size"),
        ("journal-vacuum size=101G", "invalid vacuum size"),
        ("journal-vacuum --flush", "unsupported journal-vacuum option"),
        ("journal-vacuum time=7d time=14d", "duplicate time"),
        ("journal-vacuum size=100M size=200M", "duplicate size"),
    ):
        r, _ = call(env, bad_cmd)
        assert r.returncode != 0 and err in r.stderr, (bad_cmd, r.stderr)

    (env["conf"] / "mode").write_text("readonly\n")
    r, _ = call(env, "journal-vacuum time=7d")
    assert r.returncode != 0 and "readonly" in r.stderr


def test_os_updates_and_security_upgrade(env, tmp_path) -> None:
    # Restrict PATH tail to essential coreutils/bash so host apt-get/needrestart don't leak in.
    sys_tail = tmp_path / "sys_tail"
    sys_tail.mkdir()
    for core in ("bash", "basename", "cat", "head", "env", "tr"):
        src = shutil.which(core)
        if src:
            (sys_tail / core).symlink_to(src)
    tail = str(sys_tail)
    for tool in ("apt-get",):
        p = env["bin"] / tool
        p.write_text(FAKE_BIN)
        p.chmod(0o755)

    r, log = call(env, "os-updates", path_tail=tail)
    assert r.returncode == 0
    assert "apt-get -s -q upgrade" in log
    assert "needrestart not installed (skipped)" in r.stdout

    nr = env["bin"] / "needrestart"
    nr.write_text(FAKE_BIN)
    nr.chmod(0o755)
    r, log = call(env, "os-updates", path_tail=tail)
    assert r.returncode == 0
    assert "needrestart -b -r l" in log

    r, _ = call(env, "os-updates extra", path_tail=tail)
    assert r.returncode != 0 and "usage: os-updates" in r.stderr

    r, _ = call(env, "os-security-upgrade", path_tail=tail)
    assert r.returncode != 0 and "unattended-upgrade not available" in r.stderr

    ua = env["bin"] / "unattended-upgrade"
    ua.write_text(FAKE_BIN)
    ua.chmod(0o755)
    env["log"].write_text("")
    r, log = call(env, "os-security-upgrade", path_tail=tail)
    assert r.returncode == 0
    assert "apt-get update -q" in log
    assert "unattended-upgrade -v" in log
    assert "needrestart -b -r l" in log

    r, _ = call(env, "os-security-upgrade --dist-upgrade", path_tail=tail)
    assert r.returncode != 0 and "usage: os-security-upgrade" in r.stderr

    (env["conf"] / "mode").write_text("readonly\n")
    r, _ = call(env, "os-updates", path_tail=tail)
    assert r.returncode == 0
    r, _ = call(env, "os-security-upgrade", path_tail=tail)
    assert r.returncode != 0 and "readonly" in r.stderr


def test_unit_restart(env) -> None:
    r, log = call(env, "unit-restart docker")
    assert r.returncode == 0 and "systemctl restart -- docker" in log


def test_stack_apply_unsupported_action(env) -> None:
    r, _ = call(env, "stack-apply app nuke")
    assert r.returncode != 0 and "unsupported" in r.stderr


def test_stack_apply_build_and_up_build(env) -> None:
    r_build, log_build = call(env, "stack-apply app build")
    assert r_build.returncode == 0
    cmds = [line for line in log_build.splitlines() if line.startswith("docker compose")]
    assert cmds == ["docker compose config --quiet", "docker compose build"]

    env["log"].write_text("")
    r_up, log_up = call(env, "stack-apply app up-build")
    assert r_up.returncode == 0
    cmds_up = [line for line in log_up.splitlines() if line.startswith("docker compose")]
    assert cmds_up == [
        "docker compose config --quiet",
        "docker compose build",
        "docker compose up -d --no-build",
        "docker compose ps",
    ]

    # Failed config check must abort before building/recreating.
    (env["bin"] / "docker").write_text(
        '#!/usr/bin/env bash\necho "docker $*" >> "$FAKE_LOG"\n[[ "$2" == "config" ]] && exit 1\nexit 0\n'
    )
    env["log"].write_text("")
    r_fail, log_fail = call(env, "stack-apply app up-build")
    assert r_fail.returncode != 0 and "compose build" not in log_fail and "up -d" not in log_fail


def test_stack_apply_deploy_git_ssh_and_abort(env) -> None:
    fake_git = env["bin"] / "git"
    fake_git.write_text(
        '#!/usr/bin/env bash\n'
        'echo "git $*|SSH=${GIT_SSH_COMMAND:-}" >> "$FAKE_LOG"\n'
        'exit "${FAKE_GIT_RC:-0}"\n'
    )
    fake_git.chmod(0o755)

    app_dir = env["conf"].parent / "stacks" / "app"
    # Without deploy key: BatchMode=yes only, no -i key path.
    r_no_key, log_no_key = call(env, "stack-apply app deploy")
    assert r_no_key.returncode == 0
    lines = [
        line for line in log_no_key.splitlines() if line.startswith(("git ", "docker compose"))
    ]
    assert lines[0] == (
        f"git -c safe.directory={app_dir} pull --ff-only|SSH=ssh -o BatchMode=yes"
    )
    assert lines[1:] == [
        "docker compose config --quiet",
        "docker compose build",
        "docker compose up -d --no-build",
        "docker compose ps",
    ]

    # With deploy key: GIT_SSH_COMMAND pins the key and BatchMode=yes.
    key_file = env["conf"] / "git_deploy_key"
    key_file.write_text("PRIVATE\n")
    env["log"].write_text("")
    r_key, log_key = call(env, "stack-apply app deploy")
    assert r_key.returncode == 0
    git_line = next(line for line in log_key.splitlines() if line.startswith("git "))
    assert f"git -c safe.directory={app_dir} pull --ff-only|SSH=" in git_line
    assert f"-i {key_file}" in git_line
    assert "IdentitiesOnly=yes" in git_line
    assert "BatchMode=yes" in git_line

    # Failed git pull --ff-only must abort before touching compose.
    env["log"].write_text("")
    r_fail = subprocess.run(
        [BASH, str(env["script"])],
        env={
            "PATH": f"{env['bin']}:/usr/bin:/bin",
            "FAKE_LOG": str(env["log"]),
            "USER": "tester",
            "SSH_ORIGINAL_COMMAND": "stack-apply app deploy",
            "FAKE_GIT_RC": "1",
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_fail.returncode != 0
    assert "docker compose" not in env["log"].read_text()


def test_stack_apply_down_no_volumes_and_readonly(env) -> None:
    r, log = call(env, "stack-apply app down")
    assert r.returncode == 0
    docker_lines = [line for line in log.splitlines() if line.startswith("docker compose")]
    assert docker_lines == ["docker compose down"]
    assert "-v" not in log and "--volumes" not in log and "--rmi" not in log

    (env["conf"] / "mode").write_text("readonly\n")
    for action in ("build", "up-build", "deploy", "down"):
        r_ro, _ = call(env, f"stack-apply app {action}")
        assert r_ro.returncode != 0 and "readonly" in r_ro.stderr


def test_stack_apply_services_scoping_and_guards(env) -> None:
    # Single and multiple services across compose actions.
    r_up, log_up = call(env, "stack-apply app up-build service=api service=worker")
    assert r_up.returncode == 0, r_up.stderr
    cmds_up = [line for line in log_up.splitlines() if line.startswith("docker compose")]
    assert cmds_up == [
        "docker compose config --quiet",
        "docker compose build api worker",
        "docker compose up -d --no-build api worker",
        "docker compose ps",
    ]

    env["log"].write_text("")
    r_build, log_build = call(env, "stack-apply app build service=api")
    assert r_build.returncode == 0, r_build.stderr
    assert [line for line in log_build.splitlines() if line.startswith("docker compose")] == [
        "docker compose config --quiet",
        "docker compose build api",
    ]

    env["log"].write_text("")
    r_restart, log_restart = call(env, "stack-apply app restart service=api service=web")
    assert r_restart.returncode == 0, r_restart.stderr
    assert [line for line in log_restart.splitlines() if line.startswith("docker compose")] == [
        "docker compose restart api web",
        "docker compose ps",
    ]

    env["log"].write_text("")
    r_pull_up = subprocess.run(
        [BASH, str(env["script"])],
        env={
            "PATH": f"{env['bin']}:/usr/bin:/bin",
            "FAKE_LOG": str(env["log"]),
            "USER": "tester",
            "SSH_ORIGINAL_COMMAND": "stack-apply app pull-up with-auth service=api",
        },
        input='{"auths":{}}',
        capture_output=True,
        text=True,
        check=False,
    )
    log_pull_up = env["log"].read_text()
    assert r_pull_up.returncode == 0, r_pull_up.stderr
    assert [line for line in log_pull_up.splitlines() if line.startswith("docker compose")] == [
        "docker compose config --quiet",
        "docker compose pull api",
        "docker compose up -d api",
        "docker compose ps",
    ]

    fake_git = env["bin"] / "git"
    fake_git.write_text('#!/usr/bin/env bash\necho "git $*" >> "$FAKE_LOG"\nexit 0\n')
    fake_git.chmod(0o755)
    env["log"].write_text("")
    r_deploy, log_deploy = call(env, "stack-apply app deploy service=api")
    assert r_deploy.returncode == 0, r_deploy.stderr
    assert "docker compose build api" in log_deploy
    assert "docker compose up -d --no-build api" in log_deploy

    # Guards: down rejects service=, duplicates/invalid identifiers/unknown options fail closed.
    r_down, _ = call(env, "stack-apply app down service=api")
    assert r_down.returncode != 0 and "not supported for action down" in r_down.stderr

    r_dup, _ = call(env, "stack-apply app up-build service=api service=api")
    assert r_dup.returncode != 0 and "duplicate service" in r_dup.stderr

    r_bad, _ = call(env, "stack-apply app up-build service=-flag")
    assert r_bad.returncode != 0 and "invalid identifier" in r_bad.stderr

    r_opt, _ = call(env, "stack-apply app up-build --build")
    assert r_opt.returncode != 0 and "unsupported stack-apply option" in r_opt.stderr



def test_vitals_filters_virtual_filesystems(env) -> None:
    _, log = call(env, "vitals")
    df = next(line for line in log.splitlines() if line.startswith("df "))
    assert "-x tmpfs" in df and "-x overlay" in df


def test_triage_without_docker(env) -> None:
    (env["bin"] / "docker").unlink()
    # Hermetic PATH: system dirs could expose a real docker binary and daemon.
    tools = env["bin"].parent / "tools"
    tools.mkdir()
    for name in ("env", "bash", "basename"):
        (tools / name).symlink_to(shutil.which(name) or f"/usr/bin/{name}")
    r, log = call(env, "triage", path_tail=str(tools))
    assert r.returncode == 0
    assert "docker not installed" in r.stdout
    assert "systemctl --failed" in log
    assert not any(line.startswith("docker") for line in log.splitlines())


def test_triage_checks_timers_and_oom(env) -> None:
    r, log = call(env, "triage")
    assert r.returncode == 0
    assert "systemctl --failed --no-pager --plain --no-legend" in log
    assert "systemctl --failed --type=timer --no-pager --plain --no-legend" in log
    assert "journalctl -k" in log and "oom-kill" in log


def test_unit_status(env) -> None:
    r, log = call(env, "unit-status docker")
    assert r.returncode == 0 and "systemctl status --no-pager -n 0 -- docker" in log
    r, _ = call(env, "unit-status ../x")
    assert r.returncode != 0 and "invalid identifier" in r.stderr


def test_network_status_runs_readonly_listings(env) -> None:
    for name in ("ss", "ufw", "nft", "iptables", "fail2ban-client"):
        p = env["bin"] / name
        p.write_text(FAKE_BIN)
        p.chmod(0o755)
    r, log = call(env, "network-status")
    assert r.returncode == 0
    for expected in ("ss -tulpn", "ufw status", "fail2ban-client status"):
        assert expected in log
    assert "nft list ruleset" not in log
    assert "iptables -S" not in log

    r_fw, log_fw = call(env, "network-status firewall")
    assert r_fw.returncode == 0
    for expected in ("ss -tulpn", "ufw status", "nft list ruleset", "iptables -S", "fail2ban-client status"):
        assert expected in log_fw


def test_network_status_without_tools(env, tmp_path) -> None:
    tools = tmp_path / "minimal"
    tools.mkdir()
    for name in ("env", "bash", "basename", "head"):
        (tools / name).symlink_to(shutil.which(name) or f"/usr/bin/{name}")
    r, _ = call(env, "network-status", path_tail=str(tools))
    assert r.returncode == 0
    assert "ss not installed" in r.stdout and "fail2ban-client not installed" in r.stdout


def test_network_status_rejects_args(env) -> None:
    r, _ = call(env, "network-status extra")
    assert r.returncode != 0 and "usage" in r.stderr


def test_pve_status_runs_readonly_listings(env) -> None:
    for name in ("qm", "pct", "pvesm", "zpool"):
        p = env["bin"] / name
        p.write_text(FAKE_BIN)
        p.chmod(0o755)
    r, log = call(env, "pve-status")
    assert r.returncode == 0
    assert "=== GUEST TAGS ===" in r.stdout
    for expected in ("qm list", "pct list", "pvesm status", "zpool status -x"):
        assert expected in log


def test_pve_status_without_pve_tools(env, tmp_path) -> None:
    tools = tmp_path / "minimal"
    tools.mkdir()
    # Hermetic PATH: system dirs could expose real Proxmox binaries.
    for name in ("env", "bash", "basename"):
        (tools / name).symlink_to(shutil.which(name) or f"/usr/bin/{name}")
    r, _ = call(env, "pve-status", path_tail=str(tools))
    assert r.returncode == 0 and "qm not installed" in r.stdout


def _install_template_mocks(env) -> None:
    fake_qm = """#!/usr/bin/env bash
echo "qm $*" >> "$FAKE_LOG"
if [[ "$1" == "list" ]]; then
    cat <<'EOF'
      VMID NAME                 STATUS     MEM(MB)    BOOTDISK(GB) PID
       101 app-vm               running    4096              32.00 1234
      9000 ubuntu-2404-tmpl     stopped    2048               2.20 0
EOF
elif [[ "$1" == "config" ]]; then
    if [[ "$2" == "101" ]]; then
        printf '%s\\n' "name: app-vm" "cores: 2" "memory: 4096"
    elif [[ "$2" == "9000" ]]; then
        cat <<'EOF'
name: ubuntu-2404-tmpl
template: 1
ostype: l26
cores: 2
memory: 2048
boot: order=scsi0
scsihw: virtio-scsi-single
scsi0: local-lvm:base-9000-disk-0,size=2252M
net0: virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0
tags: template;ubuntu
ciuser: ai-agent
ipconfig0: ip=dhcp
description: secret%20note%0AAPI_KEY%3D123
sshkeys: ssh-ed25519%20AAAAC3NzaC1lZDI1NTE5AAAAItest
cipassword: super-secret-password
EOF
    fi
fi
"""
    fake_pvesm = """#!/usr/bin/env bash
echo "pvesm $*" >> "$FAKE_LOG"
if [[ "$1" == "status" ]]; then
    cat <<'EOF'
Name             Type     Status           Total            Used       Available        %
local             dir     active        98497780        12345678        81123456   12.53%
local-lvm     lvmthin     active       400000000        50000000       350000000   12.50%
nas-bak           dir   inactive               0               0               0    0.00%
EOF
elif [[ "$1" == "list" ]]; then
    st="$2"
    ctype="$4"
    if [[ "$ctype" == *,* ]]; then
        echo "400 Parameter verification failed." >&2
        echo "content: invalid format - invalid content type '${ctype}'" >&2
        exit 255
    fi
    if [[ "$st" == "missing-st" ]]; then
        echo "storage '${st}' does not exist" >&2
        exit 255
    fi
    if [[ "$st" == "empty-st" ]]; then
        exit 0
    fi
    if [[ "$st" == "local" && "$ctype" == "iso" ]]; then
        echo "Volid                                       Format  Type              Size VMID"
        echo "local:iso/ubuntu-24.04-live-server-amd64.iso  iso     iso          2700000000"
    elif [[ "$st" == "local" && "$ctype" == "vztmpl" ]]; then
        echo "Volid                                       Format  Type              Size VMID"
        echo "local:vztmpl/debian-12-standard.tar.zst     tzst    vztmpl        130000000"
    elif [[ "$st" == "local-lvm" && "$ctype" == "images" ]]; then
        echo "Volid                                       Format  Type              Size VMID"
        echo "local-lvm:vm-9000-disk-0                    raw     images       2361393152 9000"
    else
        echo "storage '${st}' does not support content type '${ctype}'" >&2
        exit 255
    fi
fi
"""
    for name, body in (("qm", fake_qm), ("pvesm", fake_pvesm)):
        p = env["bin"] / name
        p.write_text(body)
        p.chmod(0o755)


def test_pve_template_list_filters_templates_and_omits_secrets(env) -> None:
    _install_template_mocks(env)
    (env["conf"] / "mode").write_text("readonly\n")
    r, log = call(env, "pve-template-list")
    assert r.returncode == 0, r.stderr
    assert "--- vmid 9000 ---" in r.stdout
    assert "name: ubuntu-2404-tmpl" in r.stdout
    assert "template: 1" in r.stdout
    assert "scsi0: local-lvm:base-9000-disk-0,size=2252M" in r.stdout
    assert "ciuser: ai-agent" in r.stdout
    assert "app-vm" not in r.stdout
    for forbidden in (
        "description:",
        "sshkeys:",
        "cipassword:",
        "secret%20note",
        "AAAAC3Nza",
        "super-secret-password",
    ):
        assert forbidden not in r.stdout
    assert "pvesm list local --content iso" in log
    assert "pvesm list local --content vztmpl" in log
    assert "pvesm list local --content images" in log
    assert "iso,vztmpl,images" not in log
    assert "pvesm list local-lvm" not in log
    assert "pvesm list nas-bak" not in log
    assert "local:iso/ubuntu-24.04-live-server-amd64.iso" in r.stdout
    assert "local:vztmpl/debian-12-standard.tar.zst" in r.stdout
    assert "does not support content type" not in r.stdout
    assert r.stdout.count("Volid ") == 1


def test_pve_template_list_storage_arg_and_denials(env) -> None:
    _install_template_mocks(env)
    r, log = call(env, "pve-template-list local-lvm")
    assert r.returncode == 0, r.stderr
    assert "pvesm list local-lvm --content iso" in log
    assert "pvesm list local-lvm --content vztmpl" in log
    assert "pvesm list local-lvm --content images" in log
    assert "iso,vztmpl,images" not in log
    assert "local-lvm:vm-9000-disk-0" in r.stdout
    assert "does not support content type" not in r.stdout

    r_missing, _ = call(env, "pve-template-list missing-st")
    assert r_missing.returncode == 0, r_missing.stderr
    assert "storage 'missing-st' does not exist" in r_missing.stdout

    r_empty, _ = call(env, "pve-template-list empty-st")
    assert r_empty.returncode == 0, r_empty.stderr
    assert "(no iso, vztmpl, or images found)" in r_empty.stdout

    env["log"].write_text("")
    for bad in ("-bad", "a..b", "a;b", "a/b"):
        r_bad, log_bad = call(env, f"pve-template-list {bad}")
        assert r_bad.returncode != 0 and "invalid identifier" in r_bad.stderr
        assert "pvesm" not in log_bad and "qm " not in log_bad

    r_extra, _ = call(env, "pve-template-list local extra")
    assert r_extra.returncode != 0 and "usage" in r_extra.stderr


def test_pve_template_list_without_pve_tools(env, tmp_path) -> None:
    tools = tmp_path / "minimal_tpl"
    tools.mkdir()
    for name in ("env", "bash", "basename"):
        (tools / name).symlink_to(shutil.which(name) or f"/usr/bin/{name}")
    r, _ = call(env, "pve-template-list", path_tail=str(tools))
    assert r.returncode == 0
    assert "qm not installed on this host; skipped" in r.stdout
    assert "pvesm not installed on this host; skipped" in r.stdout


FAKE_PVE_TOOL = """#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "$FAKE_LOG"
# 'status <vmid>' succeeds only for the vmid this tool "owns"; other verbs always succeed.
if [[ "$1" == status ]]; then
    [[ "$2" == "$OWNED_VMID" ]]
elif [[ "$1" == config ]]; then
    printf '%s\n' "cores: 2" "memory: 4096" "net0: virtio=AA:BB:CC:DD:EE:FF"
    if [[ -n "${FAKE_PVE_DESC:-}" ]]; then
        printf 'description: %s\n' "$FAKE_PVE_DESC"
    fi
    if [[ -n "${FAKE_PVE_TAGS:-}" ]]; then
        printf 'tags: %s\n' "$FAKE_PVE_TAGS"
    fi
    printf '%s\n' "scsi0: local-lvm:vm-101-disk-0"
elif [[ "$1" == set && -n "${FAKE_SET_ARG_FILE:-}" ]]; then
    printf '%s' "$3" > "$FAKE_SET_ARG_FILE"
elif [[ "$1" == listsnapshot && -n "${FAKE_PVE_SNAPS:-}" ]]; then
    printf '%b\n' "$FAKE_PVE_SNAPS"
fi
"""


@pytest.fixture
def pve_env(env):
    for name in ("qm", "pct"):
        p = env["bin"] / name
        p.write_text(FAKE_PVE_TOOL.replace("$OWNED_VMID", f"${{OWNED_{name.upper()}:-0}}"))
        p.chmod(0o755)
    (env["conf"] / "vmids.conf").write_text("101\n102\n")
    return env


def call_pve(env, command, stdin_bytes=None, extra_env=None, **owned):
    e = {
        "PATH": f"{env['bin']}:/usr/bin:/bin",
        "FAKE_LOG": str(env["log"]),
        "USER": "tester",
        "SSH_ORIGINAL_COMMAND": command,
        **{f"OWNED_{k.upper()}": v for k, v in owned.items()},
        **(extra_env or {}),
    }
    if stdin_bytes is not None:
        r = subprocess.run(
            [BASH, str(env["script"])],
            env=e,
            input=stdin_bytes,
            capture_output=True,
            check=False,
        )
        r = subprocess.CompletedProcess(
            r.args,
            r.returncode,
            r.stdout.decode("utf-8", errors="replace"),
            r.stderr.decode("utf-8", errors="replace"),
        )
    else:
        r = subprocess.run([BASH, str(env["script"])], env=e, capture_output=True, text=True, check=False)
    return r, env["log"].read_text()


def test_pve_guest_uses_qm_for_vm(pve_env) -> None:
    r, log = call_pve(pve_env, "pve-guest 101 reboot", qm="101")
    assert r.returncode == 0 and "qm reboot 101" in log and "pct reboot" not in log


def test_pve_guest_uses_pct_for_container(pve_env) -> None:
    r, log = call_pve(pve_env, "pve-guest 102 stop", pct="102")
    assert r.returncode == 0 and "pct stop 102" in log


@pytest.mark.parametrize(
    ("command", "message"),
    [
        ("pve-guest 999 start", "not in allowlist"),
        ("pve-guest 101 destroy", "unsupported pve-guest action"),
        ("pve-guest 5 start", "invalid vmid"),
        ("pve-guest 1x1 start", "invalid vmid"),
        ("pve-guest 101", "usage"),
    ],
)
def test_pve_guest_denials(pve_env, command, message) -> None:
    r, log = call_pve(pve_env, command, qm="101")
    assert r.returncode != 0 and message in r.stderr
    assert "qm start" not in log and "qm destroy" not in log


def test_pve_guest_allowed_without_vmids_conf(pve_env) -> None:
    (pve_env["conf"] / "vmids.conf").unlink()
    r, log = call_pve(pve_env, "pve-guest 101 start", qm="101")
    assert r.returncode == 0 and "qm start 101" in log


def test_pve_guest_blocked_in_readonly_mode(pve_env) -> None:
    (pve_env["conf"] / "mode").write_text("readonly\n")
    r, _ = call_pve(pve_env, "pve-guest 101 start", qm="101")
    assert r.returncode != 0 and "readonly" in r.stderr


def test_pve_snapshot_list_vm_lxc_and_readonly(pve_env) -> None:
    (pve_env["conf"] / "mode").write_text("readonly\n")
    (pve_env["conf"] / "vmids.conf").unlink()
    r_vm, log_vm = call_pve(pve_env, "pve-snapshot-list 101", qm="101")
    assert r_vm.returncode == 0 and "qm listsnapshot 101" in log_vm
    r_ct, log_ct = call_pve(pve_env, "pve-snapshot-list 102", pct="102")
    assert r_ct.returncode == 0 and "pct listsnapshot 102" in log_ct


@pytest.mark.parametrize(
    ("command", "message"),
    [
        ("pve-snapshot-list 999", "no VM or container"),
        ("pve-snapshot-list 5", "invalid vmid"),
        ("pve-snapshot-list", "usage"),
    ],
)
def test_pve_snapshot_list_denials(pve_env, command, message) -> None:
    r, _ = call_pve(pve_env, command, qm="101")
    assert r.returncode != 0 and message in r.stderr


def test_pve_snapshot_actions_vm_and_lxc(pve_env) -> None:
    r, log = call_pve(pve_env, "pve-snapshot 101 create agent-20261202-patch", qm="101")
    assert r.returncode == 0
    assert "qm snapshot 101 agent-20261202-patch" in log and "qm listsnapshot 101" in log

    r, log = call_pve(pve_env, "pve-snapshot 101 rollback human-backup", qm="101")
    assert r.returncode == 0 and "qm rollback 101 human-backup" in log

    r, log = call_pve(pve_env, "pve-snapshot 101 delete agent-20261202-patch", qm="101")
    assert r.returncode == 0 and "qm delsnapshot 101 agent-20261202-patch" in log

    r, log = call_pve(pve_env, "pve-snapshot 102 create agent-lxc-pre", pct="102")
    assert r.returncode == 0 and "pct snapshot 102 agent-lxc-pre" in log


@pytest.mark.parametrize(
    ("command", "message"),
    [
        ("pve-snapshot 101 create manual-snap", "requires 'agent-' prefix"),
        ("pve-snapshot 101 delete manual-snap", "requires 'agent-' prefix"),
        ("pve-snapshot 999 create agent-pre", "not in allowlist"),
        ("pve-snapshot 101 prune agent-pre", "unsupported pve-snapshot action"),
        ("pve-snapshot 5 create agent-pre", "invalid vmid"),
        ("pve-snapshot 101 rollback -bad", "invalid snapshot name"),
        ("pve-snapshot 101 rollback a", "invalid snapshot name"),
        ("pve-snapshot 101 rollback " + "a" * 41, "invalid snapshot name"),
        ("pve-snapshot 101 rollback 1snap", "invalid snapshot name"),
        ("pve-snapshot 101 rollback bad.name", "invalid snapshot name"),
        ("pve-snapshot 101 create", "usage"),
    ],
)
def test_pve_snapshot_denials(pve_env, command, message) -> None:
    r, log = call_pve(pve_env, command, qm="101")
    assert r.returncode != 0 and message in r.stderr
    assert "qm snapshot" not in log and "qm rollback" not in log and "qm delsnapshot" not in log


def test_pve_snapshot_blocked_in_readonly_and_missing_vmids_conf(pve_env) -> None:
    (pve_env["conf"] / "mode").write_text("readonly\n")
    for cmd in (
        "pve-snapshot 101 create agent-pre",
        "pve-snapshot 101 rollback human-backup",
        "pve-snapshot 101 delete agent-pre",
    ):
        r, _ = call_pve(pve_env, cmd, qm="101")
        assert r.returncode != 0 and "readonly" in r.stderr
    (pve_env["conf"] / "mode").unlink()
    (pve_env["conf"] / "vmids.conf").unlink()
    r, log = call_pve(pve_env, "pve-snapshot 101 create agent-pre", qm="101")
    assert r.returncode == 0 and "qm snapshot 101 agent-pre" in log


def test_pve_snapshot_gc_vm_and_lxc(pve_env) -> None:
    snaps = "\n".join([
        "`-> manual-base                2026-12-01 09:00:00       human",
        " `-> agent-20261203-mid        2026-12-03 10:00:00       mid",
        "  |-> agent-20261201-oldest    2026-12-01 10:00:00       oldest",
        "  |-> agent-20261204-newest    2026-12-04 12:00:00       newest",
        "  |-> agent-20261202-old       2026-12-02 10:00:00       old",
        "  |-> agent-notime             no-more-keys              unparseable",
        "  `-> manual-recent            2026-12-05 09:00:00       keep-human",
        "   `-> current                 no-more-keys              You are here!",
    ])
    r, log = call_pve(
        pve_env,
        "pve-snapshot-gc 101 2",
        extra_env={"FAKE_PVE_SNAPS": snaps},
        qm="101",
    )
    assert r.returncode == 0
    assert "kept 2 agent-* snapshot(s), deleted 2" in r.stdout
    assert "qm delsnapshot 101 agent-20261202-old" in log
    assert "qm delsnapshot 101 agent-20261201-oldest" in log
    assert "agent-20261204-newest" not in log.replace("listsnapshot", "")
    assert "delsnapshot 101 agent-20261203-mid" not in log
    assert "delsnapshot 101 manual-base" not in log
    assert "delsnapshot 101 manual-recent" not in log
    assert "delsnapshot 101 agent-notime" not in log
    assert "delsnapshot 101 current" not in log

    r_ct, log_ct = call_pve(
        pve_env,
        "pve-snapshot-gc 102 3",
        extra_env={"FAKE_PVE_SNAPS": "`-> agent-20261204-one 2026-12-04 12:00:00 one"},
        pct="102",
    )
    assert r_ct.returncode == 0
    assert "nothing to delete (found 1 agent-* snapshot(s), keep=3)" in r_ct.stdout
    assert "pct delsnapshot" not in log_ct


@pytest.mark.parametrize(
    ("command", "message"),
    [
        ("pve-snapshot-gc 999 2", "not in allowlist"),
        ("pve-snapshot-gc 5 2", "invalid vmid"),
        ("pve-snapshot-gc 101 0", "invalid keep count"),
        ("pve-snapshot-gc 101 51", "invalid keep count"),
        ("pve-snapshot-gc 101 -1", "invalid keep count"),
        ("pve-snapshot-gc 101 abc", "invalid keep count"),
        ("pve-snapshot-gc 101", "usage"),
    ],
)
def test_pve_snapshot_gc_denials(pve_env, command, message) -> None:
    r, log = call_pve(pve_env, command, qm="101")
    assert r.returncode != 0 and message in r.stderr
    assert "delsnapshot" not in log


def test_pve_snapshot_gc_blocked_in_readonly_and_missing_vmids_conf(pve_env) -> None:
    (pve_env["conf"] / "mode").write_text("readonly\n")
    r, _ = call_pve(pve_env, "pve-snapshot-gc 101 2", qm="101")
    assert r.returncode != 0 and "readonly" in r.stderr
    (pve_env["conf"] / "mode").unlink()
    (pve_env["conf"] / "vmids.conf").unlink()
    r, _ = call_pve(pve_env, "pve-snapshot-gc 101 2", qm="101")
    assert r.returncode == 0


def test_pve_notes_get_extracts_only_description(pve_env) -> None:
    (pve_env["conf"] / "mode").write_text("readonly\n")
    (pve_env["conf"] / "vmids.conf").unlink()
    r, log = call_pve(
        pve_env,
        "pve-notes-get 101",
        extra_env={"FAKE_PVE_DESC": "# VM 101%0ARole%3A app"},
        qm="101",
    )
    assert r.returncode == 0
    assert r.stdout == "# VM 101%0ARole%3A app\n"
    for leaked in ("cores:", "memory:", "net0:", "scsi0:"):
        assert leaked not in r.stdout
    assert "qm config 101" in log

    # Missing description line returns empty output with exit 0.
    r_empty, log_ct = call_pve(pve_env, "pve-notes-get 102", pct="102")
    assert r_empty.returncode == 0 and r_empty.stdout == "" and "pct config 102" in log_ct

    r_bad, _ = call_pve(pve_env, "pve-notes-get 5", qm="101")
    assert r_bad.returncode != 0 and "invalid vmid" in r_bad.stderr
    r_missing, _ = call_pve(pve_env, "pve-notes-get 999", qm="101")
    assert r_missing.returncode != 0 and "no VM or container" in r_missing.stderr


def test_pve_notes_set_stdin_and_guardrails(pve_env, tmp_path) -> None:
    captured = tmp_path / "desc.txt"
    payload = "- leading dash\n`backtick` $(echo injected)\n# VM 101\n"
    r, log = call_pve(
        pve_env,
        "pve-notes-set 101",
        stdin_bytes=payload.encode("utf-8"),
        extra_env={"FAKE_SET_ARG_FILE": str(captured)},
        qm="101",
    )
    assert r.returncode == 0
    assert "qm set 101 --description=" in log
    assert captured.read_text() == f"--description={payload}"

    # LXC support and exact 16384-byte payload succeeds.
    exact = b"a" * 16384
    r_ct, log_ct = call_pve(pve_env, "pve-notes-set 102", stdin_bytes=exact, pct="102")
    assert r_ct.returncode == 0 and "pct set 102 --description=" in log_ct

    # Over 16384 bytes is rejected.
    r_big, _ = call_pve(pve_env, "pve-notes-set 101", stdin_bytes=b"a" * 16385, qm="101")
    assert r_big.returncode != 0 and "exceeds 16384 bytes" in r_big.stderr

    # NUL byte is rejected.
    r_nul, _ = call_pve(pve_env, "pve-notes-set 101", stdin_bytes=b"hi\x00there", qm="101")
    assert r_nul.returncode != 0 and "NUL bytes" in r_nul.stderr

    # Allowlist, readonly, missing vmids.conf, and usage checks.
    r_unlisted, _ = call_pve(pve_env, "pve-notes-set 999", stdin_bytes=b"ok", qm="999")
    assert r_unlisted.returncode != 0 and "not in allowlist" in r_unlisted.stderr
    r_usage, _ = call_pve(pve_env, "pve-notes-set 101 extra", stdin_bytes=b"ok", qm="101")
    assert r_usage.returncode != 0 and "usage" in r_usage.stderr
    (pve_env["conf"] / "mode").write_text("readonly\n")
    r_ro, _ = call_pve(pve_env, "pve-notes-set 101", stdin_bytes=b"ok", qm="101")
    assert r_ro.returncode != 0 and "readonly" in r_ro.stderr
    (pve_env["conf"] / "mode").unlink()
    (pve_env["conf"] / "vmids.conf").unlink()
    r_noconf, _ = call_pve(pve_env, "pve-notes-set 101", stdin_bytes=b"ok", qm="101")
    assert r_noconf.returncode == 0


def test_pve_tags_get_extracts_only_tags(pve_env) -> None:
    (pve_env["conf"] / "mode").write_text("readonly\n")
    r, log = call_pve(
        pve_env,
        "pve-tags-get 101",
        extra_env={"FAKE_PVE_TAGS": "docker;operational;tofu"},
        qm="101",
    )
    assert r.returncode == 0
    assert r.stdout == "docker;operational;tofu\n"
    for leaked in ("cores:", "memory:", "net0:", "scsi0:"):
        assert leaked not in r.stdout
    assert "qm config 101" in log

    r_empty, log_ct = call_pve(pve_env, "pve-tags-get 102", pct="102")
    assert r_empty.returncode == 0 and r_empty.stdout == "" and "pct config 102" in log_ct

    r_bad, _ = call_pve(pve_env, "pve-tags-get 5", qm="101")
    assert r_bad.returncode != 0 and "invalid vmid" in r_bad.stderr
    r_missing, _ = call_pve(pve_env, "pve-tags-get 999", qm="101")
    assert r_missing.returncode != 0 and "no VM or container" in r_missing.stderr


def test_pve_tags_set_modes_and_guardrails(pve_env) -> None:
    # merge deduplicates, lowercases existing tags, and sorts deterministically.
    r_merge, log_merge = call_pve(
        pve_env,
        "pve-tags-set 101 merge apps;docker",
        extra_env={"FAKE_PVE_TAGS": "Docker;operational"},
        qm="101",
    )
    assert r_merge.returncode == 0
    assert "qm set 101 --tags=apps;docker;operational" in log_merge

    # replace overwrites existing tags on LXC.
    r_rep, log_rep = call_pve(
        pve_env,
        "pve-tags-set 102 replace lxc;manual;operational",
        extra_env={"FAKE_PVE_TAGS": "oldtag"},
        pct="102",
    )
    assert r_rep.returncode == 0
    assert "pct set 102 --tags=lxc;manual;operational" in log_rep

    # remove keeps remaining tags and deletes key when empty.
    r_rm, log_rm = call_pve(
        pve_env,
        "pve-tags-set 101 remove apps",
        extra_env={"FAKE_PVE_TAGS": "apps;docker"},
        qm="101",
    )
    assert r_rm.returncode == 0 and "qm set 101 --tags=docker" in log_rm

    r_clr, log_clr = call_pve(
        pve_env,
        "pve-tags-set 101 remove apps",
        extra_env={"FAKE_PVE_TAGS": "apps"},
        qm="101",
    )
    assert r_clr.returncode == 0 and "qm set 101 --delete tags" in log_clr

    # Guardrails: invalid tag, trailing ';', bad mode, >12 tags, allowlist, readonly.
    for cmd, msg in (
        ("pve-tags-set 101 merge BadCase", "invalid tag"),
        ("pve-tags-set 101 merge apps;", "trailing semicolon"),
        ("pve-tags-set 101 append apps", "invalid tag mode"),
        ("pve-tags-set 101 merge " + ";".join(f"t{i}" for i in range(13)), "too many tags"),
        ("pve-tags-set 999 merge apps", "not in allowlist"),
        ("pve-tags-set 101 merge", "usage"),
    ):
        r_bad, _ = call_pve(pve_env, cmd, qm="101")
        assert r_bad.returncode != 0 and msg in r_bad.stderr, (cmd, r_bad.stderr)

    (pve_env["conf"] / "mode").write_text("readonly\n")
    r_ro, _ = call_pve(pve_env, "pve-tags-set 101 merge apps", qm="101")
    assert r_ro.returncode != 0 and "readonly" in r_ro.stderr


def _setup_bootstrap_env(env, tmp_path):
    roots_dir = tmp_path / "roots" / "apps"
    roots_dir.mkdir(parents=True)
    (env["conf"] / "roots.conf").write_text(f"apps={roots_dir}\n")
    (env["conf"] / "repos.conf").write_text("git@github.com:org/\n# comment\n")

    fake_git = """#!/usr/bin/env bash
echo "git $*" >> "$FAKE_LOG"
echo "GIT_SSH_COMMAND=${GIT_SSH_COMMAND:-}" >> "$FAKE_LOG"
if [[ "$1" == "clone" ]]; then
    target="${@: -1}"
    mkdir -p "$target"
    printf 'services:\\n  web:\\n    image: nginx:alpine\\n' > "$target/docker-compose.yml"
    if [[ "${FAKE_CREATE_ENV_EXAMPLE:-0}" == "1" ]]; then
        printf 'FOO=bar\\n' > "$target/.env.example"
    fi
fi
"""
    git_bin = env["bin"] / "git"
    git_bin.write_text(fake_git)
    git_bin.chmod(0o755)

    fake_docker = """#!/usr/bin/env bash
echo "docker $*" >> "$FAKE_LOG"
if [[ "${FAKE_DOCKER_CONFIG_FAIL:-0}" == "1" ]] && [[ "$*" == *"compose config"* ]]; then
    echo "invalid compose" >&2
    exit 1
fi
"""
    docker_bin = env["bin"] / "docker"
    docker_bin.write_text(fake_docker)
    docker_bin.chmod(0o755)
    return roots_dir


def _call_bootstrap(env, command, stdin_bytes=None, extra_env=None):
    e = {
        "PATH": f"{env['bin']}:/usr/bin:/bin",
        "FAKE_LOG": str(env["log"]),
        "USER": "tester",
        "SSH_ORIGINAL_COMMAND": command,
    }
    if extra_env:
        e.update(extra_env)
    r = subprocess.run(
        [BASH, str(env["script"])],
        cwd=env["script"].parent,
        env=e,
        input=stdin_bytes,
        capture_output=True,
        check=False,
    )
    return (
        subprocess.CompletedProcess(
            r.args,
            r.returncode,
            r.stdout.decode("utf-8", errors="replace"),
            r.stderr.decode("utf-8", errors="replace"),
        ),
        env["log"].read_text(),
    )


def test_stack_bootstrap_git_and_env_example(env, tmp_path) -> None:
    roots_dir = _setup_bootstrap_env(env, tmp_path)
    (env["conf"] / "git_deploy_key").write_text("KEY")

    r, log = _call_bootstrap(
        env,
        "stack-bootstrap apps myapp git git@github.com:org/myapp.git",
        extra_env={"FAKE_CREATE_ENV_EXAMPLE": "1"},
    )
    assert r.returncode == 0, r.stderr
    assert "NOTICE: .env.example found without .env" in r.stdout
    assert "git clone -- git@github.com:org/myapp.git" in log
    assert "BatchMode=yes" in log
    assert "IdentitiesOnly=yes" in log
    assert "docker compose config --quiet" in log
    assert (roots_dir / "myapp" / "docker-compose.yml").exists()
    assert f"myapp={roots_dir / 'myapp'}" in (env["conf"] / "stacks.conf").read_text()


def test_stack_bootstrap_compose_stdin_and_rollback(env, tmp_path) -> None:
    roots_dir = _setup_bootstrap_env(env, tmp_path)
    compose = b"services:\n  web:\n    image: nginx:alpine\n"

    # Rollback on docker compose config failure: directory & stacks.conf entry must not persist.
    r_fail, _ = _call_bootstrap(
        env,
        "stack-bootstrap apps badapp compose",
        stdin_bytes=compose,
        extra_env={"FAKE_DOCKER_CONFIG_FAIL": "1"},
    )
    assert r_fail.returncode != 0
    assert not (roots_dir / "badapp").exists()
    assert "badapp=" not in (env["conf"] / "stacks.conf").read_text()

    # Valid compose succeeds and registers in stacks.conf.
    r_ok, _ = _call_bootstrap(
        env,
        "stack-bootstrap apps goodapp compose",
        stdin_bytes=compose,
    )
    assert r_ok.returncode == 0, r_ok.stderr
    assert (roots_dir / "goodapp" / "docker-compose.yml").read_bytes() == compose
    assert f"goodapp={roots_dir / 'goodapp'}" in (env["conf"] / "stacks.conf").read_text()

    # Rejects duplicate stack in stacks.conf and existing directory.
    r_dup, _ = _call_bootstrap(env, "stack-bootstrap apps goodapp compose", stdin_bytes=compose)
    assert r_dup.returncode != 0 and "already exists" in r_dup.stderr


def test_stack_bootstrap_allowlists_and_readonly(env, tmp_path) -> None:
    _setup_bootstrap_env(env, tmp_path)
    compose = b"services:\n  web:\n    image: nginx:alpine\n"

    # Unknown root denied.
    r_root, _ = _call_bootstrap(env, "stack-bootstrap unknown myapp compose", stdin_bytes=compose)
    assert r_root.returncode != 0 and "not in allowlist" in r_root.stderr

    # Disallowed repo prefix denied.
    r_repo, _ = _call_bootstrap(env, "stack-bootstrap apps myapp git https://evil.com/org/myapp.git")
    assert r_repo.returncode != 0 and "not in allowlist" in r_repo.stderr

    # NUL byte and oversize compose denied.
    r_nul, _ = _call_bootstrap(env, "stack-bootstrap apps myapp compose", stdin_bytes=b"services:\x00")
    assert r_nul.returncode != 0 and "NUL bytes" in r_nul.stderr
    r_big, _ = _call_bootstrap(env, "stack-bootstrap apps myapp compose", stdin_bytes=b"a" * 65537)
    assert r_big.returncode != 0 and "exceeds 65536 bytes" in r_big.stderr

    # Readonly mode blocks stack-bootstrap.
    (env["conf"] / "mode").write_text("readonly\n")
    r_ro, _ = _call_bootstrap(env, "stack-bootstrap apps myapp compose", stdin_bytes=compose)
    assert r_ro.returncode != 0 and "readonly" in r_ro.stderr


def _setup_updates_env(env, tmp_path):
    stacks_root = tmp_path / "stacks"
    for name in ("synced", "behind", "dirty", "nogit", "recreate"):
        d = stacks_root / name
        d.mkdir(parents=True, exist_ok=True)
        if name != "nogit":
            (d / ".git").mkdir()

    (env["conf"] / "stacks.conf").write_text(
        "\n".join(
            f"{n}={stacks_root / n}" for n in ("synced", "behind", "dirty", "nogit", "recreate")
        )
        + "\n"
    )

    fake_git = """#!/usr/bin/env bash
echo "git $*" >> "$FAKE_LOG"
while [[ "$1" == "-c" ]]; do
    shift 2
done
stack=$(basename "$PWD")
if [[ "$1" == "status" ]]; then
    [[ "$stack" == "dirty" ]] && echo " M docker-compose.yml"
    exit 0
fi
if [[ "$1" == "rev-parse" && "$2" == "--short" ]]; then
    echo "abc1234"
    exit 0
fi
if [[ "$1" == "rev-parse" && "$2" == "--abbrev-ref" ]]; then
    echo "main"
    exit 0
fi
if [[ "$1" == "ls-remote" ]]; then
    if [[ "${FAKE_LS_REMOTE_FAIL:-0}" == "1" ]]; then
        exit 128
    fi
    if [[ "$stack" == "behind" ]]; then
        echo "def5678999999999999999999999999999999999\trefs/heads/main"
    else
        echo "abc1234999999999999999999999999999999999\trefs/heads/main"
    fi
    exit 0
fi
"""
    git_bin = env["bin"] / "git"
    git_bin.write_text(fake_git)
    git_bin.chmod(0o755)

    fake_docker = """#!/usr/bin/env bash
echo "docker $*" >> "$FAKE_LOG"
stack=$(basename "$PWD")
if [[ "$1" == "compose" && "$2" == "ps" && "$3" == "-a" ]]; then
    if [[ "$stack" == "recreate" ]]; then
        echo "running"
    elif [[ "${FAKE_DEGRADED:-0}" == "1" ]]; then
        echo "running"
        echo "exited"
    else
        echo "running"
        echo "running"
    fi
    exit 0
fi
if [[ "$1" == "compose" && "$2" == "ps" && "$3" == "-q" ]]; then
    echo "cid1"
    exit 0
fi
if [[ "$1" == "inspect" ]]; then
    if [[ "$*" == *"{{.Image}}"* ]]; then
        echo "sha256:old"
    else
        echo "nginx:alpine"
    fi
    exit 0
fi
if [[ "$1" == "compose" && "$2" == "config" && "$3" == "--images" ]]; then
    echo "nginx:alpine"
    exit 0
fi
if [[ "$1" == "image" && "$2" == "inspect" ]]; then
    if [[ "$*" == *"RepoDigests"* ]]; then
        if [[ "${FAKE_LOCAL_ONLY:-0}" == "1" ]]; then
            exit 0
        fi
        echo "nginx@sha256:1111111111111111111111111111111111111111111111111111111111111111"
        exit 0
    fi
    if [[ "$stack" == "recreate" ]]; then
        echo "sha256:new"
    else
        echo "sha256:old"
    fi
    exit 0
fi
if [[ "$1" == "buildx" && "$2" == "imagetools" && "$3" == "inspect" ]]; then
    if [[ "${FAKE_REGISTRY_NO_AUTH:-0}" == "1" ]]; then
        echo "ERROR: manifest request 401 Unauthorized" >&2
        exit 1
    fi
    if [[ "${FAKE_REGISTRY_ERR:-0}" == "1" ]]; then
        echo "error inspecting" >&2
        exit 1
    fi
    if [[ "${FAKE_UPDATE_AVAILABLE:-0}" == "1" ]]; then
        echo "Digest: sha256:2222222222222222222222222222222222222222222222222222222222222222"
    else
        echo "Digest: sha256:1111111111111111111111111111111111111111111111111111111111111111"
    fi
    exit 0
fi
if [[ "$1" == "manifest" && "$2" == "inspect" ]]; then
    if [[ "${FAKE_REGISTRY_NO_AUTH:-0}" == "1" ]]; then
        echo "errors: unauthorized: authentication required" >&2
        exit 1
    fi
    if [[ "${FAKE_REGISTRY_ERR:-0}" == "1" ]]; then
        echo "error inspecting manifest" >&2
        exit 1
    fi
    if [[ "${FAKE_UPDATE_AVAILABLE:-0}" == "1" ]]; then
        printf '{"Descriptor":{"digest":"sha256:%s"}}\n' \
            "2222222222222222222222222222222222222222222222222222222222222222"
    else
        printf '{"Descriptor":{"digest":"sha256:%s"}}\n' \
            "1111111111111111111111111111111111111111111111111111111111111111"
    fi
    exit 0
fi
"""
    docker_bin = env["bin"] / "docker"
    docker_bin.write_text(fake_docker)
    docker_bin.chmod(0o755)


def test_stack_updates_offline_and_readonly(env, tmp_path) -> None:
    _setup_updates_env(env, tmp_path)
    (env["conf"] / "mode").write_text("readonly\n")
    (env["conf"] / "git_deploy_key").write_text("KEY")

    r, log = _call_bootstrap(
        env,
        "stack-updates offline synced behind dirty nogit recreate",
    )
    assert r.returncode == 0, r.stderr
    lines = r.stdout.strip().splitlines()
    assert lines[0] == "STACK\tRUNNING\tGIT\tIMAGE\tSTATUS"
    rows = {line.split("\t")[0]: line.split("\t") for line in lines[1:]}

    assert rows["synced"] == ["synced", "2/2", "synced", "in-sync", "ok"]
    assert rows["behind"] == ["behind", "2/2", "behind(abc1234->def5678)", "in-sync", "update-git"]
    assert rows["dirty"] == ["dirty", "2/2", "dirty", "in-sync", "dirty"]
    assert rows["nogit"] == ["nogit", "2/2", "no-git", "in-sync", "ok"]
    assert rows["recreate"] == ["recreate", "1/1", "synced", "pending-recreate", "pending-recreate"]
    assert "imagetools inspect" not in log


def test_stack_updates_registry_and_errors(env, tmp_path) -> None:
    _setup_updates_env(env, tmp_path)

    r_sync, log_sync = _call_bootstrap(
        env,
        "stack-updates registry synced",
    )
    assert r_sync.returncode == 0, r_sync.stderr
    assert "docker buildx imagetools inspect" in log_sync
    assert r_sync.stdout.strip().splitlines()[1] == "synced\t2/2\tsynced\tin-sync\tok"

    r_upd, log = _call_bootstrap(
        env,
        "stack-updates registry synced",
        extra_env={"FAKE_UPDATE_AVAILABLE": "1"},
    )
    assert r_upd.returncode == 0, r_upd.stderr
    assert "docker buildx imagetools inspect" in log
    assert r_upd.stdout.strip().splitlines()[1] == "synced\t2/2\tsynced\tupdate-available\tupdate-image"

    r_err, _ = _call_bootstrap(
        env,
        "stack-updates registry synced",
        extra_env={"FAKE_REGISTRY_ERR": "1"},
    )
    assert r_err.returncode == 0
    assert r_err.stdout.strip().splitlines()[1] == "synced\t2/2\tsynced\tregistry-err\tregistry-err"

    r_no_auth, _ = _call_bootstrap(
        env,
        "stack-updates registry synced",
        extra_env={"FAKE_REGISTRY_NO_AUTH": "1"},
    )
    assert r_no_auth.returncode == 0
    assert (
        r_no_auth.stdout.strip().splitlines()[1]
        == "synced\t2/2\tsynced\tregistry-no-auth\tregistry-no-auth"
    )

    r_ls_err, _ = _call_bootstrap(
        env,
        "stack-updates offline synced",
        extra_env={"FAKE_LS_REMOTE_FAIL": "1", "FAKE_DEGRADED": "1"},
    )
    assert r_ls_err.returncode == 0
    assert r_ls_err.stdout.strip().splitlines()[1] == "synced\t1/2\tls-remote-err\tin-sync\tdegraded"

    r_bad_mode, _ = _call_bootstrap(env, "stack-updates invalid synced")
    assert r_bad_mode.returncode != 0 and "unsupported stack-updates mode" in r_bad_mode.stderr


def test_self_update_guards_and_atomic_replace(env, tmp_path) -> None:
    payload_file = tmp_path / "remote_ctl_payload.sh"
    (env["bin"] / "curl").write_text(
        "#!/usr/bin/env bash\n"
        'echo "curl $*" >> "$FAKE_LOG"\n'
        'if [[ "${FAKE_CURL_FAIL:-}" == "1" ]]; then echo "curl: (22) 404" >&2; exit 22; fi\n'
        'out=""\n'
        'while [[ $# -gt 0 ]]; do\n'
        '    case "$1" in\n'
        '        -o) out="$2"; shift 2 ;;\n'
        '        *) shift ;;\n'
        '    esac\n'
        'done\n'
        f'cp "{payload_file}" "$out"\n'
    )
    (env["bin"] / "curl").chmod(0o755)
    original = env["script"].read_text()

    # Rejects extra arguments.
    r_args, _ = call(env, "self-update https://evil.example/ctl")
    assert r_args.returncode != 0 and "usage: self-update" in r_args.stderr

    # Blocked in readonly mode.
    (env["conf"] / "mode").write_text("readonly\n")
    r_ro, _ = call(env, "self-update")
    assert r_ro.returncode != 0 and "readonly" in r_ro.stderr
    (env["conf"] / "mode").unlink()

    # Download failure leaves current script untouched.
    r_dl, _ = _call_bootstrap(env, "self-update", extra_env={"FAKE_CURL_FAIL": "1"})
    assert r_dl.returncode != 0
    assert env["script"].read_text() == original

    # Non-bash payload (e.g. HTML error page) is rejected before replacing.
    payload_file.write_text("<html>not found</html>\n")
    r_shebang, _ = call(env, "self-update")
    assert r_shebang.returncode != 0 and "shebang" in r_shebang.stderr
    assert env["script"].read_text() == original

    # Invalid bash syntax is rejected before replacing.
    payload_file.write_text("#!/usr/bin/env bash\nif then fi\n")
    r_syntax, _ = call(env, "self-update")
    assert r_syntax.returncode != 0 and "syntax check" in r_syntax.stderr
    assert env["script"].read_text() == original

    # Identical content is a clean no-op.
    payload_file.write_text(original)
    r_same, log_same = call(env, "self-update")
    assert r_same.returncode == 0, r_same.stderr
    assert "already up to date" in r_same.stdout
    expected_url = "https://raw.githubusercontent.com/ye-sandbox/infra-agent-mcp/main/remote/infra-agent-ctl"
    assert expected_url in log_same

    # Valid new version atomically replaces script.
    updated = original + "\n# updated-marker\n"
    payload_file.write_text(updated)
    r_upd, _ = call(env, "self-update")
    assert r_upd.returncode == 0, r_upd.stderr
    assert "updated infra-agent-ctl" in r_upd.stdout
    assert env["script"].read_text() == updated


def _init_git_repo(repo_dir: Path, compose_text: str = "services:\n  web:\n    image: nginx:alpine\n"):
    repo_dir.mkdir(parents=True, exist_ok=True)
    g_env = {
        "PATH": "/usr/bin:/bin",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, env=g_env, check=True)
    (repo_dir / "docker-compose.yml").write_text(compose_text)
    subprocess.run(["git", "add", "."], cwd=repo_dir, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo_dir, env=g_env, check=True)
    return g_env


def test_stack_bootstrap_bundle_and_rollback(env, tmp_path) -> None:
    roots_dir = _setup_bootstrap_env(env, tmp_path)
    # Remove fake git so infra-agent-ctl uses real git for bundle verify + clone.
    (env["bin"] / "git").unlink()
    (env["conf"] / "repos.conf").write_text("https://github.com/org/\n")

    upstream = tmp_path / "upstream"
    _init_git_repo(upstream)
    bundle_file = tmp_path / "app.bundle"
    subprocess.run(
        ["git", "-C", str(upstream), "bundle", "create", str(bundle_file), "HEAD", "refs/heads/main"],
        check=True,
    )
    bundle_bytes = bundle_file.read_bytes()

    # Rollback on docker compose config failure leaves no directory or stacks.conf entry.
    r_fail, _ = _call_bootstrap(
        env,
        "stack-bootstrap apps badbundle bundle https://github.com/org/badbundle.git",
        stdin_bytes=bundle_bytes,
        extra_env={"FAKE_DOCKER_CONFIG_FAIL": "1"},
    )
    assert r_fail.returncode != 0
    assert not (roots_dir / "badbundle").exists()
    assert "badbundle=" not in (env["conf"] / "stacks.conf").read_text()

    # Valid bundle clones, sets origin to repo_url, validates compose, and registers stack.
    r_ok, log = _call_bootstrap(
        env,
        "stack-bootstrap apps goodbundle bundle https://github.com/org/goodbundle.git",
        stdin_bytes=bundle_bytes,
    )
    assert r_ok.returncode == 0, r_ok.stderr
    assert "docker compose config --quiet" in log
    origin = subprocess.run(
        ["git", "-C", str(roots_dir / "goodbundle"), "remote", "get-url", "origin"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert origin == "https://github.com/org/goodbundle.git"
    assert f"goodbundle={roots_dir / 'goodbundle'}" in (env["conf"] / "stacks.conf").read_text()

    # Disallowed repo_url prefix fails when repos.conf is present.
    r_repo, _ = _call_bootstrap(
        env,
        "stack-bootstrap apps evilbundle bundle https://evil.com/org/evil.git",
        stdin_bytes=bundle_bytes,
    )
    assert r_repo.returncode != 0 and "not in allowlist" in r_repo.stderr

    # Empty and corrupt bundles fail closed.
    r_empty, _ = _call_bootstrap(env, "stack-bootstrap apps emptyb bundle", stdin_bytes=b"")
    assert r_empty.returncode != 0 and "empty" in r_empty.stderr
    r_corrupt, _ = _call_bootstrap(env, "stack-bootstrap apps badb bundle", stdin_bytes=b"not a bundle")
    assert r_corrupt.returncode != 0

    # Oversized bundle fails closed (test cap logic using small GIT_BUNDLE_MAX_BYTES).
    small_ctl = tmp_path / "ctl_small"
    small_ctl.write_text(
        env["script"].read_text().replace("GIT_BUNDLE_MAX_BYTES=52428800", "GIT_BUNDLE_MAX_BYTES=10")
    )
    small_ctl.chmod(0o755)
    r_big = subprocess.run(
        [BASH, str(small_ctl)],
        cwd=tmp_path,
        env={
            "PATH": f"{env['bin']}:/usr/bin:/bin",
            "FAKE_LOG": str(env["log"]),
            "USER": "tester",
            "SSH_ORIGINAL_COMMAND": "stack-bootstrap apps bigb bundle",
        },
        input=bundle_bytes,
        capture_output=True,
        check=False,
    )
    assert r_big.returncode != 0 and b"exceeds 10 bytes" in r_big.stderr


def test_stack_sync_real_git_and_guards(env, tmp_path) -> None:
    _setup_bootstrap_env(env, tmp_path)
    (env["bin"] / "git").unlink()

    upstream = tmp_path / "upstream"
    g_env = _init_git_repo(upstream, compose_text="services:\n  web:\n    image: nginx:1\n")
    stack_dir = tmp_path / "stacks" / "syncapp"
    subprocess.run(["git", "clone", str(upstream), str(stack_dir)], check=True)
    (env["conf"] / "stacks.conf").write_text(f"syncapp={stack_dir}\n")

    # Commit v2 upstream and create bundle.
    (upstream / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:2\n")
    subprocess.run(["git", "add", "."], cwd=upstream, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "v2"], cwd=upstream, env=g_env, check=True)
    bundle_v2 = tmp_path / "v2.bundle"
    subprocess.run(
        ["git", "-C", str(upstream), "bundle", "create", str(bundle_v2), "HEAD", "refs/heads/main"],
        check=True,
    )

    # pull-only fast-forwards without running docker compose up.
    env["log"].write_text("")
    r_pull, log_pull = _call_bootstrap(
        env, "stack-sync syncapp main pull-only", stdin_bytes=bundle_v2.read_bytes()
    )
    assert r_pull.returncode == 0, r_pull.stderr
    assert "image: nginx:2" in (stack_dir / "docker-compose.yml").read_text()
    assert "docker compose up" not in log_pull

    # Commit v3 upstream and sync with build=True.
    (upstream / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:3\n")
    subprocess.run(["git", "add", "."], cwd=upstream, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "v3"], cwd=upstream, env=g_env, check=True)
    bundle_v3 = tmp_path / "v3.bundle"
    subprocess.run(
        ["git", "-C", str(upstream), "bundle", "create", str(bundle_v3), "HEAD", "refs/heads/main"],
        check=True,
    )

    env["log"].write_text("")
    r_build, log_build = _call_bootstrap(
        env, "stack-sync syncapp main build", stdin_bytes=bundle_v3.read_bytes()
    )
    assert r_build.returncode == 0, r_build.stderr
    assert "image: nginx:3" in (stack_dir / "docker-compose.yml").read_text()
    compose_cmds = [line for line in log_build.splitlines() if line.startswith("docker compose")]
    assert compose_cmds == [
        "docker compose config --quiet",
        "docker compose build",
        "docker compose up -d --no-build",
        "docker compose ps",
    ]

    # service= scoping works in build mode and fails closed in pull-only / invalid cases.
    r_svc_pull, _ = _call_bootstrap(
        env, "stack-sync syncapp main pull-only service=web", stdin_bytes=bundle_v3.read_bytes()
    )
    assert r_svc_pull.returncode != 0 and "only supported when mode is build" in r_svc_pull.stderr

    r_svc_dup, _ = _call_bootstrap(
        env, "stack-sync syncapp main build service=web service=web", stdin_bytes=bundle_v3.read_bytes()
    )
    assert r_svc_dup.returncode != 0 and "duplicate service" in r_svc_dup.stderr

    r_svc_bad, _ = _call_bootstrap(
        env, "stack-sync syncapp main build service=-bad", stdin_bytes=bundle_v3.read_bytes()
    )
    assert r_svc_bad.returncode != 0 and "invalid identifier" in r_svc_bad.stderr

    env["log"].write_text("")
    r_svc_build, log_svc_build = _call_bootstrap(
        env,
        "stack-sync syncapp main build service=web service=worker",
        stdin_bytes=bundle_v3.read_bytes(),
    )
    assert r_svc_build.returncode == 0, r_svc_build.stderr
    assert [line for line in log_svc_build.splitlines() if line.startswith("docker compose")] == [
        "docker compose config --quiet",
        "docker compose build web worker",
        "docker compose up -d --no-build web worker",
        "docker compose ps",
    ]

    # Dirty working tree refuses sync.
    (stack_dir / "untracked.txt").write_text("dirty\n")
    r_dirty, _ = _call_bootstrap(
        env, "stack-sync syncapp main build", stdin_bytes=bundle_v3.read_bytes()
    )
    assert r_dirty.returncode != 0 and "uncommitted local changes" in r_dirty.stderr
    (stack_dir / "untracked.txt").unlink()

    # Diverged local commit refuses --ff-only merge.
    (stack_dir / "local.txt").write_text("local\n")
    subprocess.run(["git", "add", "."], cwd=stack_dir, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "local"], cwd=stack_dir, env=g_env, check=True)
    (upstream / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:4\n")
    subprocess.run(["git", "add", "."], cwd=upstream, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "v4"], cwd=upstream, env=g_env, check=True)
    bundle_v4 = tmp_path / "v4.bundle"
    subprocess.run(
        ["git", "-C", str(upstream), "bundle", "create", str(bundle_v4), "HEAD", "refs/heads/main"],
        check=True,
    )
    r_div, _ = _call_bootstrap(
        env, "stack-sync syncapp main build", stdin_bytes=bundle_v4.read_bytes()
    )
    assert r_div.returncode != 0

    # Non-git directory and readonly mode fail closed.
    nogit_dir = tmp_path / "stacks" / "nogit"
    nogit_dir.mkdir(parents=True)
    (env["conf"] / "stacks.conf").write_text(f"syncapp={stack_dir}\nnogit={nogit_dir}\n")
    r_nogit, _ = _call_bootstrap(
        env, "stack-sync nogit main build", stdin_bytes=bundle_v4.read_bytes()
    )
    assert r_nogit.returncode != 0 and "not a git repository" in r_nogit.stderr

    (env["conf"] / "mode").write_text("readonly\n")
    r_ro, _ = _call_bootstrap(
        env, "stack-sync syncapp main build", stdin_bytes=bundle_v4.read_bytes()
    )
    assert r_ro.returncode != 0 and "readonly" in r_ro.stderr


def test_stack_updates_no_auth_ahead_and_diverged(env, tmp_path) -> None:
    _setup_updates_env(env, tmp_path)
    stacks_root = tmp_path / "stacks"
    for name in ("ahead", "diverged"):
        d = stacks_root / name
        d.mkdir(parents=True, exist_ok=True)
        (d / ".git").mkdir()
    with (env["conf"] / "stacks.conf").open("a") as f:
        f.write(f"ahead={stacks_root / 'ahead'}\ndiverged={stacks_root / 'diverged'}\n")

    fake_git = """#!/usr/bin/env bash
echo "git $*" >> "$FAKE_LOG"
while [[ "$1" == "-c" ]]; do
    shift 2
done
stack=$(basename "$PWD")
if [[ "$1" == "status" ]]; then
    exit 0
fi
if [[ "$1" == "rev-parse" && "$2" == "--short" ]]; then
    echo "abc1234"
    exit 0
fi
if [[ "$1" == "rev-parse" && "$2" == "--abbrev-ref" ]]; then
    echo "main"
    exit 0
fi
if [[ "$1" == "ls-remote" ]]; then
    if [[ "${FAKE_NO_AUTH:-0}" == "1" ]]; then
        echo "fatal: could not read Username for 'https://github.com': terminal prompts disabled" >&2
        exit 128
    fi
    echo "def5678999999999999999999999999999999999\trefs/heads/main"
    exit 0
fi
if [[ "$1" == "cat-file" && "$2" == "-t" ]]; then
    [[ "$stack" == "ahead" || "$stack" == "diverged" ]] && echo "commit"
    exit 0
fi
if [[ "$1" == "merge-base" && "$2" == "--is-ancestor" ]]; then
    if [[ "$stack" == "ahead" && "$3" == "def5678"* ]]; then
        exit 0
    fi
    exit 1
fi
"""
    (env["bin"] / "git").write_text(fake_git)
    (env["bin"] / "git").chmod(0o755)

    r_adv, _ = _call_bootstrap(env, "stack-updates offline behind ahead diverged")
    assert r_adv.returncode == 0, r_adv.stderr
    rows = {line.split("\t")[0]: line.split("\t") for line in r_adv.stdout.strip().splitlines()[1:]}
    assert rows["behind"] == ["behind", "2/2", "behind(abc1234->def5678)", "in-sync", "update-git"]
    assert rows["ahead"] == ["ahead", "2/2", "ahead(abc1234->def5678)", "in-sync", "git-ahead"]
    assert rows["diverged"] == ["diverged", "2/2", "diverged(abc1234<>def5678)", "in-sync", "git-diverged"]

    r_noauth, _ = _call_bootstrap(
        env, "stack-updates offline ahead", extra_env={"FAKE_NO_AUTH": "1"}
    )
    assert r_noauth.returncode == 0, r_noauth.stderr
    assert r_noauth.stdout.strip().splitlines()[1] == "ahead\t2/2\tno-auth(abc1234)\tin-sync\tgit-no-auth"


def test_git_terminal_prompt_disabled_in_deploy_and_bootstrap(env, tmp_path) -> None:
    _setup_bootstrap_env(env, tmp_path)
    (env["bin"] / "git").write_text(
        '#!/usr/bin/env bash\n'
        'echo "git $*|PROMPT=${GIT_TERMINAL_PROMPT:-}" >> "$FAKE_LOG"\n'
        'if [[ "$*" == *"clone"* ]]; then\n'
        '  mkdir -p "${@: -1}"\n'
        '  printf "services:\\n  web:\\n    image: nginx\\n" > "${@: -1}/docker-compose.yml"\n'
        'fi\n'
    )
    (env["bin"] / "git").chmod(0o755)

    r_dep, log_dep = call(env, "stack-apply app deploy")
    assert r_dep.returncode == 0
    assert "|PROMPT=0" in log_dep

    env["log"].write_text("")
    r_boot, log_boot = _call_bootstrap(
        env, "stack-bootstrap apps myapp git git@github.com:org/myapp.git"
    )
    assert r_boot.returncode == 0
    assert "|PROMPT=0" in log_boot


def test_stack_env_set_atomic_0600_and_validation(env, tmp_path) -> None:
    sample_val = "super_secret_value_xyz"
    payload = f"# header\nDB_PASS={sample_val}\nAPI_KEY=abc=123\n"
    r = _call_bootstrap(env, "stack-env-set app", stdin_bytes=payload.encode("utf-8"))[0]
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().splitlines() == ["DB_PASS=[SET]", "API_KEY=[SET]"]
    assert sample_val not in r.stdout

    dot_env = tmp_path / "stacks" / "app" / ".env"
    assert dot_env.read_text() == payload
    assert (dot_env.stat().st_mode & 0o777) == 0o600

    # Reject invalid syntax, empty payload, NUL bytes, oversized payload, and readonly mode.
    r_bad = _call_bootstrap(env, "stack-env-set app", stdin_bytes=b"NOT_VALID_LINE\n")[0]
    assert r_bad.returncode != 0
    assert "DENIED:" in r_bad.stderr

    r_empty = _call_bootstrap(env, "stack-env-set app", stdin_bytes=b"")[0]
    assert r_empty.returncode != 0

    r_nul = _call_bootstrap(env, "stack-env-set app", stdin_bytes=b"A=1\x00\n")[0]
    assert r_nul.returncode != 0
    assert "NUL" in r_nul.stderr

    r_big = _call_bootstrap(env, "stack-env-set app", stdin_bytes=b"A=" + b"x" * 65537)[0]
    assert r_big.returncode != 0
    assert "65536" in r_big.stderr

    (env["conf"] / "mode").write_text("readonly\n")
    r_ro = _call_bootstrap(env, "stack-env-set app", stdin_bytes=payload.encode("utf-8"))[0]
    assert r_ro.returncode != 0
    assert "readonly" in r_ro.stderr


def test_monorepo_stack_subdirectory_git_commands(env, tmp_path) -> None:
    _setup_bootstrap_env(env, tmp_path)
    (env["bin"] / "git").unlink()

    # Build a bare/upstream monorepo with two stack subdirectories: gateway and homepage.
    upstream = tmp_path / "monorepo-upstream"
    upstream.mkdir()
    g_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=upstream, env=g_env, check=True)
    for sub in ("gateway", "homepage"):
        (upstream / sub).mkdir()
        (upstream / sub / "docker-compose.yml").write_text(
            f"services:\n  {sub}:\n    image: nginx:1\n"
        )
    subprocess.run(["git", "add", "."], cwd=upstream, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "init monorepo"], cwd=upstream, env=g_env, check=True)

    mono_dir = tmp_path / "stacks" / "homelab"
    subprocess.run(["git", "clone", str(upstream), str(mono_dir)], check=True)
    gw_dir = mono_dir / "gateway"
    hp_dir = mono_dir / "homepage"
    (env["conf"] / "stacks.conf").write_text(f"gateway={gw_dir}\nhomepage={hp_dir}\n")

    # stack-updates should detect the enclosing monorepo root and report synced.
    r_sync_status, _ = _call_bootstrap(env, "stack-updates offline gateway homepage")
    assert r_sync_status.returncode == 0, r_sync_status.stderr
    rows = [line.split("\t") for line in r_sync_status.stdout.strip().splitlines()[1:]]
    assert [r[0] for r in rows] == ["gateway", "homepage"]
    assert all(r[2] == "synced" for r in rows), rows

    # stack-plan should show git branch status and run docker compose in the subdirectory.
    r_plan, _ = _call_bootstrap(env, "stack-plan gateway")
    assert r_plan.returncode == 0, r_plan.stderr
    assert "## main...origin/main" in r_plan.stdout
    assert "compose config: OK" in r_plan.stdout

    # Advance upstream monorepo and verify stack-updates reports behind, then stack-sync updates it.
    (upstream / "gateway" / "docker-compose.yml").write_text(
        "services:\n  gateway:\n    image: nginx:2\n"
    )
    subprocess.run(["git", "add", "."], cwd=upstream, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "v2 gateway"], cwd=upstream, env=g_env, check=True)

    r_behind, _ = _call_bootstrap(env, "stack-updates offline gateway")
    assert r_behind.returncode == 0, r_behind.stderr
    assert "\tbehind(" in r_behind.stdout

    bundle_v2 = tmp_path / "mono-v2.bundle"
    subprocess.run(
        ["git", "-C", str(upstream), "bundle", "create", str(bundle_v2), "HEAD", "refs/heads/main"],
        check=True,
    )
    env["log"].write_text("")
    r_sync, log_sync = _call_bootstrap(
        env, "stack-sync gateway main build", stdin_bytes=bundle_v2.read_bytes()
    )
    assert r_sync.returncode == 0, r_sync.stderr
    assert "image: nginx:2" in (gw_dir / "docker-compose.yml").read_text()
    assert [line for line in log_sync.splitlines() if line.startswith("docker compose")] == [
        "docker compose config --quiet",
        "docker compose build",
        "docker compose up -d --no-build",
        "docker compose ps",
    ]

    # Dirty file anywhere in the monorepo blocks stack-sync and surfaces as dirty in stack-updates.
    (hp_dir / "untracked.txt").write_text("dirty\n")
    r_dirty_up, _ = _call_bootstrap(env, "stack-updates offline gateway")
    assert r_dirty_up.returncode == 0
    assert "\tdirty\t" in r_dirty_up.stdout

    r_dirty_sync, _ = _call_bootstrap(
        env, "stack-sync gateway main build", stdin_bytes=bundle_v2.read_bytes()
    )
    assert r_dirty_sync.returncode != 0 and "uncommitted local changes" in r_dirty_sync.stderr
    (hp_dir / "untracked.txt").unlink()

    # stack-apply deploy should also work from a monorepo subdirectory.
    (upstream / "gateway" / "docker-compose.yml").write_text(
        "services:\n  gateway:\n    image: nginx:3\n"
    )
    subprocess.run(["git", "add", "."], cwd=upstream, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "v3 gateway"], cwd=upstream, env=g_env, check=True)
    r_deploy, _ = _call_bootstrap(env, "stack-apply gateway deploy")
    assert r_deploy.returncode == 0, r_deploy.stderr
    assert "image: nginx:3" in (gw_dir / "docker-compose.yml").read_text()


def test_stack_prev_capture_and_rollback(env, tmp_path) -> None:
    g_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "t@e.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "t@e.com",
    }
    stack_dir = tmp_path / "stacks" / "rollapp"
    stack_dir.mkdir(parents=True)
    subprocess.run(["git", "init", "-b", "main"], cwd=stack_dir, env=g_env, check=True)
    (stack_dir / "docker-compose.yml").write_text("services:\n  web:\n    image: app:latest\n")
    subprocess.run(["git", "add", "."], cwd=stack_dir, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "v1"], cwd=stack_dir, env=g_env, check=True)
    v1_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=stack_dir, text=True).strip()

    (env["conf"] / "stacks.conf").write_text(f"rollapp={stack_dir}\n")
    (env["bin"] / "docker").write_text(
        """#!/usr/bin/env bash
echo "docker $*" >> "$FAKE_LOG"
if [[ "$1" == "ps" && "$2" == "-q" ]]; then
    echo "cid111"
    exit 0
fi
if [[ "$1" == "inspect" ]]; then
    echo "app:latest=sha256:old123"
    exit 0
fi
if [[ "$1" == "image" && "$2" == "inspect" ]]; then
    if [[ "$3" == "sha256:missing" ]]; then
        exit 1
    fi
    exit 0
fi
exit 0
"""
    )
    (env["bin"] / "docker").chmod(0o755)

    # Missing .infra-agent-prev fails closed.
    r_missing, _ = call(env, "stack-rollback rollapp")
    assert r_missing.returncode != 0
    assert "no rollback state" in r_missing.stderr

    # stack-apply up-build captures .infra-agent-prev (0600) and keeps git status clean.
    env["log"].write_text("")
    r_up, _ = call(env, "stack-apply rollapp up-build")
    assert r_up.returncode == 0, r_up.stderr
    prev_file = stack_dir / ".infra-agent-prev"
    assert prev_file.is_file()
    assert (prev_file.stat().st_mode & 0o777) == 0o600
    prev_text = prev_file.read_text()
    assert "ACTION=up-build\n" in prev_text
    assert f"GIT_HEAD={v1_sha}\n" in prev_text
    assert "IMAGE=app:latest=sha256:old123\n" in prev_text
    porcelain = subprocess.check_output(["git", "status", "--porcelain"], cwd=stack_dir, text=True)
    assert porcelain.strip() == ""

    # Advance git to v2, then roll back to v1.
    (stack_dir / "docker-compose.yml").write_text("services:\n  web:\n    image: app:v2\n")
    subprocess.run(["git", "add", "."], cwd=stack_dir, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "v2"], cwd=stack_dir, env=g_env, check=True)

    # Dirty working tree blocks rollback.
    (stack_dir / "dirty.txt").write_text("dirty\n")
    r_dirty, _ = call(env, "stack-rollback rollapp")
    assert r_dirty.returncode != 0
    assert "uncommitted local changes" in r_dirty.stderr
    (stack_dir / "dirty.txt").unlink()

    env["log"].write_text("")
    r_rb, _ = call(env, "stack-rollback rollapp")
    assert r_rb.returncode == 0, r_rb.stderr
    head_after = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=stack_dir, text=True).strip()
    assert head_after == v1_sha
    assert "image: app:latest" in (stack_dir / "docker-compose.yml").read_text()
    log_lines = env["log"].read_text().splitlines()
    assert "docker tag sha256:old123 app:latest" in log_lines
    compose_cmds = [line for line in log_lines if line.startswith("docker compose")]
    assert compose_cmds == [
        "docker compose config --quiet",
        "docker compose up -d",
        "docker compose ps",
    ]

    # Pruned image emits a warning without aborting compose up -d.
    prev_file.write_text(f"TIMESTAMP=2026-12-15T00:00:00Z\nACTION=up-build\nGIT_HEAD={v1_sha}\nIMAGE=app:latest=sha256:missing\n")
    r_warn, _ = call(env, "stack-rollback rollapp")
    assert r_warn.returncode == 0, r_warn.stderr
    assert "WARN: previous image sha256:missing (app:latest) not found locally" in r_warn.stdout

    # readonly mode blocks stack-rollback.
    (env["conf"] / "mode").write_text("readonly\n")
    r_ro, _ = call(env, "stack-rollback rollapp")
    assert r_ro.returncode != 0
    assert "readonly" in r_ro.stderr


def test_host_exec_and_readonly_and_bounds(env) -> None:
    r, _ = _call_bootstrap(env, "host-exec 10", stdin_bytes=b"echo hello-facilitator\n")
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "hello-facilitator"

    # Rejects empty, NUL, and oversized payloads, plus invalid timeouts.
    r_empty, _ = _call_bootstrap(env, "host-exec 10", stdin_bytes=b"")
    assert r_empty.returncode != 0 and "empty" in r_empty.stderr
    r_nul, _ = _call_bootstrap(env, "host-exec 10", stdin_bytes=b"echo\x00hi")
    assert r_nul.returncode != 0 and "NUL" in r_nul.stderr
    r_big, _ = _call_bootstrap(env, "host-exec 10", stdin_bytes=b"a" * 16385)
    assert r_big.returncode != 0 and "exceeds 16384" in r_big.stderr
    r_bad_t, _ = _call_bootstrap(env, "host-exec abc", stdin_bytes=b"echo hi")
    assert r_bad_t.returncode != 0 and "invalid timeout_s" in r_bad_t.stderr

    # readonly mode blocks host-exec.
    (env["conf"] / "mode").write_text("readonly\n")
    r_ro, _ = _call_bootstrap(env, "host-exec 10", stdin_bytes=b"echo hi")
    assert r_ro.returncode != 0 and "readonly" in r_ro.stderr


def test_stack_updates_autodiscovery(env) -> None:
    # No stack names passed: reads stacks from stacks.conf, or prints header if empty.
    (env["conf"] / "stacks.conf").unlink()
    r_empty, _ = call(env, "stack-updates offline")
    assert r_empty.returncode == 0
    assert r_empty.stdout.strip() == "STACK\tRUNNING\tGIT\tIMAGE\tSTATUS"


def test_stack_discover_and_host_exec_stack_and_triage_with_logs(env, tmp_path) -> None:
    # Discover from roots.conf when stacks.conf is absent.
    (env["conf"] / "stacks.conf").unlink()
    apps_root = tmp_path / "apps-root"
    (apps_root / "webapp").mkdir(parents=True)
    (apps_root / "webapp" / "compose.yaml").write_text("services:\n  web:\n    image: nginx\n")
    (env["conf"] / "roots.conf").write_text(f"apps={apps_root}\n")

    r_disc, _ = call(env, "stack-discover")
    assert r_disc.returncode == 0, r_disc.stderr
    assert "webapp\tdiscovered\t" in r_disc.stdout
    assert "root:apps" in r_disc.stdout

    # host-exec <timeout> <stack> runs inside the discovered stack dir.
    r_exec, _ = _call_bootstrap(env, "host-exec 10 webapp", stdin_bytes=b"pwd\n")
    assert r_exec.returncode == 0, r_exec.stderr
    assert r_exec.stdout.strip() == str(apps_root / "webapp")

    # triage with-logs fetches degraded container logs in the same call.
    (env["bin"] / "docker").write_text(
        '#!/usr/bin/env bash\n'
        'if [[ "$1" == "ps" && "$*" == *"status=exited"* ]]; then\n'
        '  printf "api\\tExited (1)\\texited\\n"\n'
        'elif [[ "$1" == "logs" ]]; then\n'
        '  printf "2026-12-16T00:00:00Z INFO boot\\n2026-12-16T00:00:01Z ERROR crash\\n"\n'
        'fi\n'
    )
    (env["bin"] / "docker").chmod(0o755)
    r_tr, _ = call(env, "triage with-logs")
    assert r_tr.returncode == 0, r_tr.stderr
    assert "=== DEGRADED LOGS ===" in r_tr.stdout
    assert "--- container: api ---" in r_tr.stdout
    assert "ERROR crash" in r_tr.stdout


def test_stack_plan_multi_service_hint(env) -> None:
    (env["bin"] / "docker").write_text(
        '#!/usr/bin/env bash\n'
        'if [[ "$1" == "compose" && "$2" == "config" && "$3" == "--services" ]]; then\n'
        '  printf "api\\nworker\\npostgres\\n"\n'
        'fi\n'
    )
    (env["bin"] / "docker").chmod(0o755)
    r_multi, _ = call(env, "stack-plan app")
    assert r_multi.returncode == 0, r_multi.stderr
    assert "hint: multi-service stack (api,worker,postgres)" in r_multi.stdout

    (env["bin"] / "docker").write_text(
        '#!/usr/bin/env bash\n'
        'if [[ "$1" == "compose" && "$2" == "config" && "$3" == "--services" ]]; then\n'
        '  printf "api\\n"\n'
        'fi\n'
    )
    (env["bin"] / "docker").chmod(0o755)
    r_single, _ = call(env, "stack-plan app")
    assert r_single.returncode == 0, r_single.stderr
    assert "hint: multi-service stack" not in r_single.stdout


def test_stack_apply_async_job_lifecycle_and_guards(env) -> None:
    import time

    # Unsupported action with async fails closed.
    r_bad_action, _ = call(env, "stack-apply app up async")
    assert r_bad_action.returncode != 0 and "only supported for build" in r_bad_action.stderr

    # Valid async up-build spawns detached job and completes cleanly.
    r_spawn, _ = call(env, "stack-apply app up-build async service=api")
    assert r_spawn.returncode == 0, r_spawn.stderr
    job_fields = dict(
        line.split("=", 1) for line in r_spawn.stdout.splitlines() if "=" in line
    )
    job_id = job_fields["JOB_ID"]
    assert job_fields["STACK"] == "app"
    assert job_fields["ACTION"] == "up-build"
    assert job_fields["SERVICES"] == "api"
    assert job_fields["STATUS"] == "running"

    done_file = env["jobs"] / f"{job_id}.done"
    deadline = time.monotonic() + 5.0
    while not done_file.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert done_file.exists(), "async job did not complete in time"

    r_status, _ = call(env, f"stack-job-status {job_id} 20")
    assert r_status.returncode == 0, r_status.stderr
    assert f"JOB_ID={job_id}" in r_status.stdout
    assert "STATUS=succeeded" in r_status.stdout
    assert "EXIT_CODE=0" in r_status.stdout
    assert "[job] finished ok" in r_status.stdout

    log = env["log"].read_text()
    assert "docker compose build api" in log
    assert "docker compose up -d --no-build api" in log

    # Invalid job_id fails closed.
    r_bad_id, _ = call(env, "stack-job-status ../etc/passwd 20")
    assert r_bad_id.returncode != 0 and "invalid job_id" in r_bad_id.stderr

    # Unknown job_id fails closed.
    r_missing, _ = call(env, "stack-job-status job-missing-1234 20")
    assert r_missing.returncode != 0 and "not found" in r_missing.stderr

    # Active running job blocks duplicate async job on the same stack.
    fake_active = "job-active-0001"
    (env["jobs"] / f"{fake_active}.meta").write_text(
        f"JOB_ID={fake_active}\nSTACK=app\nACTION=up-build\nSERVICES=\nSTARTED_AT=2026-12-20T00:00:00Z\n"
    )
    (env["jobs"] / f"{fake_active}.pid").write_text(f"{os.getpid()}\n")
    r_dup_job, _ = call(env, "stack-apply app up-build async")
    assert r_dup_job.returncode != 0 and fake_active in r_dup_job.stderr

    # Stale dead PID without .done reconciles to failed; readonly skips writing .done.
    (env["jobs"] / f"{fake_active}.pid").write_text("999999999\n")
    (env["conf"] / "mode").write_text("readonly\n")
    r_ro_status, _ = call(env, f"stack-job-status {fake_active} 10")
    assert r_ro_status.returncode == 0, r_ro_status.stderr
    assert "STATUS=failed" in r_ro_status.stdout
    assert not (env["jobs"] / f"{fake_active}.done").exists()

    (env["conf"] / "mode").unlink()
    r_rw_status, _ = call(env, f"stack-job-status {fake_active} 10")
    assert r_rw_status.returncode == 0, r_rw_status.stderr
    assert "STATUS=failed" in r_rw_status.stdout
    assert (env["jobs"] / f"{fake_active}.done").exists()


def test_stack_sync_async_and_gc(env, tmp_path) -> None:
    import time

    # Patch MAX_STORED_JOBS=2 to verify GC prunes older finished jobs.
    env["script"].write_text(
        env["script"].read_text().replace("MAX_STORED_JOBS=50", "MAX_STORED_JOBS=2")
    )
    env["jobs"].mkdir(parents=True, exist_ok=True)
    for idx in range(3):
        jid = f"job-old-0000000{idx}"
        meta = env["jobs"] / f"{jid}.meta"
        meta.write_text(
            f"JOB_ID={jid}\nSTACK=other\nACTION=build\nSERVICES=\nSTARTED_AT=2026-12-20T00:00:0{idx}Z\n"
        )
        (env["jobs"] / f"{jid}.done").write_text(
            "STATUS=succeeded\nFINISHED_AT=2026-12-20T00:00:01Z\nEXIT_CODE=0\n"
        )
        (env["jobs"] / f"{jid}.log").write_text("ok\n")
        os.utime(meta, (1700000000 + idx, 1700000000 + idx))

    upstream = tmp_path / "sync-async-up"
    upstream.mkdir()
    g_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@t",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@t",
    }
    subprocess.run(["git", "init", "-b", "main"], cwd=upstream, env=g_env, check=True)
    (upstream / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:1\n")
    subprocess.run(["git", "add", "."], cwd=upstream, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "v1"], cwd=upstream, env=g_env, check=True)

    stack_dir = env["conf"].parent / "stacks" / "app"
    subprocess.run(["git", "clone", str(upstream), str(stack_dir)], check=True, env=g_env)

    (upstream / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:2\n")
    subprocess.run(["git", "add", "."], cwd=upstream, env=g_env, check=True)
    subprocess.run(["git", "commit", "-m", "v2"], cwd=upstream, env=g_env, check=True)
    bundle = tmp_path / "v2.bundle"
    subprocess.run(
        ["git", "-C", str(upstream), "bundle", "create", str(bundle), "HEAD", "refs/heads/main"],
        check=True,
    )

    # pull-only rejects async.
    r_pull_async, _ = _call_bootstrap(
        env, "stack-sync app main pull-only async", stdin_bytes=bundle.read_bytes()
    )
    assert r_pull_async.returncode != 0 and "only supported when mode is build" in r_pull_async.stderr

    r_sync, _ = _call_bootstrap(
        env, "stack-sync app main build async service=web", stdin_bytes=bundle.read_bytes()
    )
    assert r_sync.returncode == 0, r_sync.stderr
    assert "image: nginx:2" in (stack_dir / "docker-compose.yml").read_text()
    job_id = dict(line.split("=", 1) for line in r_sync.stdout.splitlines() if "=" in line)["JOB_ID"]

    deadline = time.monotonic() + 5.0
    while not (env["jobs"] / f"{job_id}.done").exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert (env["jobs"] / f"{job_id}.done").exists()

    # GC pruned oldest finished job (job-old-00000000), keeping active job + 2 newest finished.
    remaining = sorted(p.name for p in env["jobs"].glob("*.meta"))
    assert "job-old-00000000.meta" not in remaining
    assert "job-old-00000001.meta" in remaining
    assert "job-old-00000002.meta" in remaining
    assert f"{job_id}.meta" in remaining
