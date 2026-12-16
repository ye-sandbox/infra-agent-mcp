# NOTES.md — Active Contracts and Runtime Memory

> Stores the active runtime contracts (WHAT interacts with WHAT), live communication topology, and critical gotchas.
> Historical architectural decisions live in [`docs/adr/decisions.md`](../docs/adr/decisions.md).

---

## How to Use this File

1. **Read before planning.** Active contracts and gotchas here take precedence over unstated defaults.
2. **Keep this file lean:** Only store ACTIVE contracts, live topology, open technical debt, and critical gotchas.
3. **Architectural decisions:** Record in [`docs/adr/decisions.md`](../docs/adr/decisions.md). Do NOT accumulate historical decisions here.
4. **CRITICAL INVARIANT:** NEVER create task-specific headings (e.g., `## [Task XX.Y]`) in `NOTES.md`.

---

## Active Contracts

### 1. MCP Server <-> Remote Dispatcher Protocol

| MCP Tool (`server.py`) | Remote Command (`infra-agent-ctl`) | Tier Policy (`policy.py`) | Notes |
|---|---|---|---|
| `list_hosts()` | *(local YAML only)* | All tiers | Reads `INFRA_AGENT_HOSTS` (default `hosts.yaml`). |
| `audit_summary(since_hours, host)` | *(local JSONL only)* | All tiers | Summarizes `INFRA_AGENT_AUDIT_LOG` (default `<hosts_dir>/audit.jsonl`, `off` disables) as compact TSV (`TOOL`, `HOST`, `ok`/`denied`/`error`, `duration_ms`, `output_chars`). |
| `host_vitals(host)` | `vitals` | All tiers | Read-only (`uptime`, `nproc`, `free -h`, `df -h`, `docker system df`). |
| `os_updates(host)` | `os-updates` | All tiers | Read-only (`apt-get -s -q upgrade`, `/var/run/reboot-required`, `needrestart -b -r l` if installed). |
| `service_triage(host, verbose)` | `triage [verbose]` | All tiers | Read-only (`restarting`/`exited`, `unhealthy`, `running` count or `verbose` TSV without `Image`, `systemctl --failed`, failed timers, 24h kernel OOM kills; container checks skipped if Docker is absent). |
| `fleet_triage(hosts, verbose)` | `triage [verbose]` *(parallel)* | All tiers | Read-only parallel triage across all/selected hosts; returns compact TSV + failure details only for degraded/errored hosts (unless `verbose=True`). |
| `service_logs(host, target, source, lines, since, errors_only, grep)` | `docker-logs <target> <lines> [since=...] [errors=1] [grep=...]` / `journal <target> <lines> ...` | All tiers | `lines` clamped `1..500`; `since` matches `^[0-9]{1,4}[smhd]$`; `grep` matches `^[a-zA-Z0-9._:/-]+$` (no leading `-`, `<= 64` chars, `grep -iF`); `journal` requires `target in allowed_units`. |
| `unit_status(host, unit)` | `unit-status <unit>` | All tiers | `systemctl status -n 0`; requires `unit in allowed_units`. |
| `pve_status(host)` | `pve-status` | All tiers | Read-only `qm list`, `pct list`, `pvesm status`, `zpool status -x`; each missing binary is skipped with a notice. |
| `pve_template_list(host, storage)` | `pve-template-list [storage]` | All tiers | Read-only; inspects `template: 1` VMs (`qm list` + filtered `qm config` omitting `description`, `sshkeys`, `cipassword`) and `pvesm list <storage> --content iso,vztmpl,images` (requested `storage` validated with `validate_ident`, or active `dir` storages); missing `qm`/`pvesm` skipped. |
| `pve_snapshot_list(host, vmid)` | `pve-snapshot-list <vmid>` | All tiers | Read-only `qm listsnapshot` / `pct listsnapshot`; `vmid` validated `100..999999999`. |
| `pve_notes_get(host, vmid)` | `pve-notes-get <vmid>` | All tiers | Read-only; extracts ONLY the `description:` line from `qm/pct config`, URL-decodes in Python, then redacts and truncates. |
| `host_network(host, include_firewall)` | `network-status [firewall]` | All tiers | Read-only `ss -tulpn`, `ufw status`, `fail2ban-client status`; `include_firewall=True` adds `nft list ruleset` / `iptables -S` (capped at 200 lines); each missing binary is skipped with a notice. |
| `stack_logs(host, stack, lines, since, errors_only, grep)` | `stack-logs <stack> <lines> [since=...] [errors=1] [grep=...]` | All tiers | `lines` clamped `1..500`; same `since`/`errors_only`/`grep` validation as `service_logs`; requires `stack in allowed_stacks`. |
| `stack_plan(host, stack)` | `stack-plan <stack>` | All tiers | Runs `git status -sb`, `docker compose config --quiet`, `docker compose ps`. |
| `stack_updates(host, check_registry)` | `stack-updates <offline\|registry> <stack1> ...` | All tiers (requires non-empty `allowed_stacks`) | Low-token TSV (`STACK`, `RUNNING`, `GIT`, `IMAGE`, `STATUS`); checks `docker compose ps -a`, `git ls-remote` (`GIT_TERMINAL_PROMPT=0`, distinguishes `synced`, `behind`, `ahead`, `diverged`, `no-auth(<sha>)`, `ls-remote-err`) + dirty state, local image ID vs running container, and optional registry digest comparison via `buildx imagetools inspect` / `manifest inspect -v` vs `.RepoDigests` (distinguishes `registry-no-auth` from `registry-err`; `180s` timeout when `check_registry=True`, `60s` otherwise). Locally resolves `no-auth(<sha>)` rows via `git ls-remote` when `stack_repos[stack]` is configured. Works in `readonly` mode. |
| `fleet_updates(hosts, check_registry)` | `stack-updates <offline\|registry> ...` *(parallel)* | All tiers | Parallel `stack_updates` across all/selected hosts with `allowed_stacks`; returns one consolidated `HOST\tSTACK\tRUNNING\tGIT\tIMAGE\tSTATUS` TSV. |
| `stack_apply(host, stack, action, confirm, verify)` | `stack-apply <stack> <action> [with-auth]` | `operational` (`down` needs `confirm=True`; others direct) / `critical` (`confirm=True`) / `sensitive` (denied) | `action` in `("pull", "up", "restart", "pull-up", "build", "up-build", "deploy", "down")`; `pull-up` = `config --quiet` → `pull` → `up -d`; `pull`/`pull-up` pipe ephemeral workstation `DOCKER_CONFIG` JSON (`<= 16384` bytes, `/dev/shm`, `0700`/`0600`, wiped after `pull` & on `EXIT`) via `stdin` when `with-auth` is passed (`INFRA_AGENT_REGISTRY_AUTH=0` disables); `up-build` = `config --quiet` → `up -d --build` → `ps`; `deploy` = `GIT_TERMINAL_PROMPT=0` `git pull --ff-only` (optional `/etc/infra-agent-ctl/git_deploy_key` via `GIT_SSH_COMMAND` `BatchMode=yes`) → `config --quiet` → `up -d --build` → `ps`; `build`/`up-build`/`deploy` use `180s` timeout; `down` never passes `-v`/`--volumes`/`--rmi`; `verify=True` (container-starting actions only) runs `stack-updates offline` + `stack-plan` and auto-triggers `stack-rollback` on failure. Blocked remotely if `/etc/infra-agent-ctl/mode` == `readonly`. |
| `stack_bootstrap(host, root, stack, source, repo_url, compose_yaml, confirm, branch)` | `stack-bootstrap <root> <stack> <git\|bundle\|compose> [repo_url]` | `operational` (direct) / `critical` (`confirm=True`) / `sensitive` (denied) | `root` in `allowed_stack_roots` AND remote `roots.conf`; `git` requires `repo_url` matching `allowed_repo_prefixes` AND remote `repos.conf` (`GIT_TERMINAL_PROMPT=0`, optional `git_deploy_key`); `bundle` creates a local single-branch git bundle (`<= 52428800` bytes) using workstation credentials, pipes over `stdin`, runs `git bundle verify` + `git clone`, and sets `origin` to `repo_url` (checked against `repos.conf` if present); `compose` pipes `compose_yaml` over `stdin` (`<= 65536` UTF-8 bytes, fails closed on secrets); validates with `docker compose config --quiet`, appends `<stack>=<root_dir>/<stack>` to `stacks.conf`, rolls back on failure; `180s` timeout. Blocked if `mode` == `readonly`. |
| `stack_sync(host, stack, branch, repo_url, build, confirm, verify)` | `stack-sync <stack> <branch> <build\|pull-only>` | `operational` (direct) / `critical` (`confirm=True`) / `sensitive` (denied) | Resolves `repo_url` (or `host.stack_repos[stack]`), validates against `allowed_repo_prefixes`, creates a local single-branch git bundle (`<= 52428800` bytes) using workstation credentials, pipes over SSH `stdin`, runs `git bundle verify` against the enclosing git root (`resolve_git_root`, supporting both per-stack repos and monorepo subdirectories), refuses dirty working trees, captures `.infra-agent-prev`, fetches `refs/heads/<branch>` + `merge --ff-only FETCH_HEAD`, and if `build=True` runs `docker compose config --quiet` → `up -d --build` → `ps` (`180s` timeout); `verify=True` runs `stack-updates offline` + `stack-plan` and auto-triggers `stack-rollback` on failure. Blocked if `mode` == `readonly`. |
| `stack_rollback(host, stack, confirm)` | `stack-rollback <stack>` | `operational` & `critical` (`confirm=True`) / `sensitive` (denied) | Restores `.infra-agent-prev` (`0600` captured before `stack-apply` / `stack-sync`, excluded via `info/exclude`): refuses dirty git trees, runs `git reset --hard <GIT_HEAD>`, re-tags recorded `IMAGE=<ref>=<id>` pairs if present locally, and runs `docker compose config --quiet` → `up -d` → `ps` (`180s` timeout). Blocked if `mode` == `readonly`. |
| `stack_env_set(host, stack, env_file, confirm)` | `stack-env-set <stack>` | `operational` (direct) / `critical` (`confirm=True`) / `sensitive` (denied) | Reads local `env_file` (`<= 65536` UTF-8 bytes, no NUL bytes, valid `KEY=VALUE` syntax), pipes via SSH `stdin` (never in `$SSH_ORIGINAL_COMMAND` or `syslog`), atomically writes `<stack_dir>/.env` (`0600`) for `stack` in `stacks.conf`, and returns only `KEY=[SET]` key names. Blocked if `mode` == `readonly`. |
| `pve_guest_action(host, vmid, action, confirm)` | `pve-guest <vmid> <action>` | `operational` (`start` direct; `stop`/`reboot` need `confirm=True`) / `critical` (`confirm=True`) / `sensitive` (denied) | `action` in `("start", "stop", "reboot")`; `vmid` 100..999999999 in `allowed_vmids` AND remote `/etc/infra-agent-ctl/vmids.conf` (missing file denies). Blocked if `mode` == `readonly`. |
| `pve_snapshot_action(host, vmid, action, name, confirm)` | `pve-snapshot <vmid> <action> <name>` | `operational` (`create` direct; `rollback`/`delete` need `confirm=True`) / `critical` (`confirm=True`) / `sensitive` (denied) | `action` in `("create", "rollback", "delete")`; `name` matches `^[a-zA-Z][a-zA-Z0-9_-]{1,39}$`; `create`/`delete` require `agent-` prefix on both sides; `vmid` in `allowed_vmids` AND remote `vmids.conf`. Blocked if `mode` == `readonly`. |
| `pve_snapshot_gc(host, vmid, keep, confirm)` | `pve-snapshot-gc <vmid> <keep>` | `operational` & `critical` (`confirm=True`) / `sensitive` (denied) | `keep` validated `1..50` on both sides; prunes older timestamped `agent-*` snapshots sorted newest-first, never touching human/manual or unparseable snapshots; `vmid` in `allowed_vmids` AND remote `vmids.conf`. Blocked if `mode` == `readonly`. |
| `pve_notes_set(host, vmid, notes, confirm)` | `pve-notes-set <vmid>` | `operational` (direct) / `critical` (`confirm=True`) / `sensitive` (denied) | Markdown piped over SSH `stdin` (capped at `16384` UTF-8 bytes on both sides; NUL bytes rejected); fails closed if `redact_secrets(notes) != notes`; `vmid` in `allowed_vmids` AND remote `vmids.conf`. Blocked if `mode` == `readonly`. |
| `docker_prune(host, confirm)` | `docker-prune` | `operational` (direct) / `critical` (`confirm=True`) / `sensitive` (denied) | Only `docker image prune -f` + `docker builder prune -f` (dangling images, build cache); no `-a`, volumes, or args. Blocked if `mode` == `readonly`. |
| `journal_vacuum(host, vacuum_time, vacuum_size, confirm)` | `journal-vacuum [time=<val>] [size=<val>]` | `operational` (direct) / `critical` (`confirm=True`) / `sensitive` (denied) | Runs `journalctl` with bounded `--vacuum-time` (`1h..8760h`, `1d..365d`, `1w..52w`) and/or `--vacuum-size` (`10M..102400M`, `1G..100G`); requires at least one bound. Blocked if `mode` == `readonly`. |
| `os_security_upgrade(host, confirm)` | `os-security-upgrade` | `operational` (direct) / `critical` (`confirm=True`) / `sensitive` (denied) | Runs `apt-get update -q` + `unattended-upgrade -v` (security-only policy), then reports `/var/run/reboot-required` and `needrestart -b -r l` (`180s` timeout). Requires recent `agent-*` snapshot when `pve_host` + `pve_vmid` are configured. Blocked if `mode` == `readonly`. |
| `unit_restart(host, unit, confirm)` | `unit-restart <unit>` | `operational` (direct) / `critical` (`confirm=True`) / `sensitive` (denied) | Requires `unit in restart_units`. Blocked remotely if `/etc/infra-agent-ctl/mode` == `readonly`. |
| `self_update(host, confirm)` | `self-update` | `operational` & `critical` (`confirm=True`) / `sensitive` (denied) | Downloads `remote/infra-agent-ctl` only from pinned GitHub raw `https://` URL, validates shebang + `bash -n`, skips if `cmp -s` identical, atomically replaces via `install` + `mv`. Blocked if `mode` == `readonly`. |

### 1b. Read-Only MCP Resources & Prompts (`server.py`)

| Primitive | Identifier | Behavior & Guardrails |
|---|---|---|
| Resource (`application/json`) | `infra://hosts` | Sanitized summary of hosts, tiers, `INFRA_AGENT_MODE`, and allowlists (omits `ssh_host`, redacted). |
| Resource (`text/markdown`) | `infra://profiles/{host}` | Reads `profiles/<host>.md` (`validate_identifier`, symlink/path confined to `profiles/`, `redact_secrets` + `_truncate`). |
| Resource (`text/plain`) | `infra://audit/summary` | Local audit summary via `summarize_audit(resolve_audit_log_path(_DEFAULT_CONFIG))`. |
| Prompt | `triage_fleet(hosts="")` | Read-only workflow: `list_hosts` -> `fleet_triage` -> filtered `service_logs` / `stack_logs`. |
| Prompt | `safe_stack_deploy(host, stack)` | Safe deploy workflow: `stack_plan` -> `stack_updates` -> `stack_sync` or `stack_apply(verify=True)` (respecting `CHANGE_REQUEST`) -> `stack_logs`. |

### 2. Cross-Boundary Security Invariants

- **Identifier Regex:** `^[a-zA-Z0-9][a-zA-Z0-9._-]*$` + reject `".."` MUST match identically in [`src/infra_agent_mcp/policy.py`](../src/infra_agent_mcp/policy.py) (`validate_identifier`) and [`remote/infra-agent-ctl`](../remote/infra-agent-ctl) (`validate_ident`).
- **Log Filter Validation:** `since` (`^[0-9]{1,4}[smhd]$`, numeric >= `1`) and `grep` (`^[a-zA-Z0-9._:/-]+$`, `1..64` chars, no leading `-`, matched with `grep -iF --`) MUST match identically in `policy.py` (`validate_since` / `validate_log_grep`) and `remote/infra-agent-ctl` (`validate_since` / `validate_log_grep`).
- **Journal Vacuum Bounds:** `vacuum_time` (`^[1-9][0-9]{0,3}[hdw]$`: `1h..8760h`, `1d..365d`, `1w..52w`) and `vacuum_size` (`^[1-9][0-9]{0,5}[MG]$`: `10M..102400M`, `1G..100G`) MUST match identically in `policy.py` (`validate_vacuum_time` / `validate_vacuum_size`) and `remote/infra-agent-ctl`.
- **Zero-Token Cron Pre-Check (`infra-agent-check`):** Runs `triage`, `stack-updates`, and optional `network-status` (`--network`) directly via `_run_remote` with local state diffing (`INFRA_AGENT_CHECK_STATE`, cooldown `21600s` default) and outputs `{"wakeAgent": false}` or a redacted JSON diff without invoking an LLM.
- **Output Guardrails:** All remote output passes through `redact_secrets()` before `_truncate()` (log tools keep the tail, others the head; `INFRA_AGENT_MAX_OUTPUT_CHARS`, default `32000`).
- **VMID Bounds:** `100..999999999` MUST match in `policy.py` (`_VMID_MIN`/`_VMID_MAX`) and `remote/infra-agent-ctl` (`validate_vmid`).
- **Snapshot Name Regex & Namespace:** `^[a-zA-Z][a-zA-Z0-9_-]{1,39}$` MUST match in `policy.py` (`_SNAPSHOT_NAME_RE`) and `remote/infra-agent-ctl` (`validate_snapshot_name`); `create` and `delete` MUST enforce the `agent-` prefix on both sides. `pve_snapshot_gc` / `pve-snapshot-gc` MUST enforce `keep` in `1..50` (`_SNAPSHOT_GC_KEEP_MIN`..`_SNAPSHOT_GC_KEEP_MAX`) and only delete timestamped `agent-*` snapshots.
- **VM Notes Payload Cap & Transport:** `16384` UTF-8 bytes MUST match in `policy.py` (`_PVE_NOTES_MAX_BYTES`) and `remote/infra-agent-ctl` (`PVE_NOTES_MAX_BYTES`). Notes travel over `stdin` (`$SSH_ORIGINAL_COMMAND` remains strictly tokenized) and `policy.py` fails closed when `redact_secrets(notes) != notes`.
- **Stack Bootstrap & Sync Payload Caps & Allowlists:** `65536` UTF-8 bytes MUST match in `policy.py` (`_COMPOSE_YAML_MAX_BYTES`) and `remote/infra-agent-ctl` (`COMPOSE_YAML_MAX_BYTES`), and `52428800` bytes (50 MiB) MUST match in `policy.py` (`_GIT_BUNDLE_MAX_BYTES`) and `remote/infra-agent-ctl` (`GIT_BUNDLE_MAX_BYTES`). Inline `compose_yaml` and git bundles travel over SSH `stdin`; `policy.py` fails closed when `redact_secrets(compose_yaml) != compose_yaml` or `redact_secrets(repo_url) != repo_url`. `root` and `repo_url` prefixes are enforced on both sides (`allowed_stack_roots`/`allowed_repo_prefixes`/`stack_repos` in `hosts.yaml` AND `/etc/infra-agent-ctl/roots.conf` + `repos.conf`).
- **Blind-Pipe `.env` Cap & Transport:** `65536` UTF-8 bytes MUST match in `policy.py` (`_ENV_FILE_MAX_BYTES`) and `remote/infra-agent-ctl` (`ENV_FILE_MAX_BYTES`). `.env` contents travel exclusively over SSH `stdin` (never `$SSH_ORIGINAL_COMMAND`/`syslog`), are written atomically with `0600` permissions, and `stack_env_set` returns only `KEY=[SET]` key names.
- **Ephemeral Docker Auth Cap & Transport:** `16384` bytes MUST match in `policy.py` (`_DOCKER_AUTH_MAX_BYTES`) and `remote/infra-agent-ctl` (`DOCKER_AUTH_MAX_BYTES`). Workstation registry auth travels exclusively over SSH `stdin` for `stack-apply <stack> <pull|pull-up> with-auth`, lives in an ephemeral `/dev/shm` `DOCKER_CONFIG` (`0700`/`0600`), and is wiped immediately after `docker compose pull` and on `EXIT`.
- **Global Operation Mode & Satellite Inventory:** `INFRA_AGENT_MODE` (`observer` | `supervised` | `standard` | `autonomous`, default `standard`) never relaxes `sensitive` hosts or remote `readonly` mode. `hosts.generated.yaml` alongside `INFRA_AGENT_HOSTS` is additive-only (`allowed_stacks` and `stack_repos` on non-`sensitive` hosts only).
- **SSH Hardening:** `_run_remote` enforces `-T`, `ConnectTimeout=5`, `BatchMode=yes`, `ClearAllForwardings=yes`, `ServerAliveInterval=15`, `ServerAliveCountMax=2`, and `60s` asyncio timeout (`180s` for `build`/`up-build`/`deploy`/`stack-bootstrap`/`stack-sync`/`stack_updates(check_registry=True)`/`os_security_upgrade`).

---

## Gotchas & Pitfalls

- **`docker ps` filter conjunction:** Passing multiple `--filter` flags of different types (e.g. `status=` + `health=`) acts as a logical AND in Docker CLI. Keep `restarting`/`exited` and `health=unhealthy` as separate `docker ps` calls in `remote/infra-agent-ctl`.
- **Remote `ForceCommand` + `sudo`:** `authorized_keys` invokes `sudo -n /usr/local/bin/infra-agent-ctl`, which reads `$SSH_ORIGINAL_COMMAND`. Do not break `SSH_ORIGINAL_COMMAND` preservation in `sudoers` (`env_keep += "SSH_ORIGINAL_COMMAND"` if `env_reset` is active, or direct `ForceCommand`).

---

## Deliberate Technical Debt

| Debt | Rationale | Revisit When |
|---|---|---|
