# ARCHIVE.md — Historical Log of Completed Tasks

> Batches archived after Git tag (or when `TASK.md` log exceeds ~15 entries).
> Canonical header: `## [vX.Y.Z] - YYYY-MM-DD`. Deep detail: `git log`.

---

## [v0.2.0] - 2026-12-18

| Task | Title | Commit(s) | Date |
|---|---|---|---|
| [24.3] | Add read-only MCP resources and reusable prompts | `39b013d` | 2026-12-16 |
| [24.2] | Extract redaction and SSH transport modules preserving compatibility | `ad0b669` | 2026-12-16 |
| [24.1] | Add GitHub Actions CI and cross-boundary contract parity tests | `9641052` | 2026-12-16 |
| [23.2] | Add scoped `os_updates` and `os_security_upgrade` in `remote/infra-agent-ctl` and `server.py` | `4aff9f7` | 2026-12-15 |
| [23.1] | Add scoped `journal_vacuum` command/tool in `remote/infra-agent-ctl` and `server.py` | `23dc86c` | 2026-12-15 |
| [22.3] | Add transactional rollout smoke check (`verify=True` with auto-rollback) in `server.py` | `cbccdd1` | 2026-12-15 |
| [22.2] | Add `stack_rollback` (`.infra-agent-prev` state capture & restore) in `remote/infra-agent-ctl` and `server.py` | `3b90772` | 2026-12-15 |
| [22.1] | Add `pve_snapshot_gc` (`agent-*` retention GC) in `remote/infra-agent-ctl` and `server.py` | `854d347` | 2026-12-15 |
| [21.3] | Standardize structured `CHANGE_REQUEST` confirmation payload for `confirm=True` gates | `5aa63e2` | 2026-12-15 |
| [21.2] | Enforce snapshot-before-mutate prerequisite (`pve_host` / `pve_vmid` / `snapshot_max_age_hours`) | `ef22a0d` | 2026-12-14 |
| [21.1] | Add configurable `maintenance_windows` policy (`America/Sao_Paulo` default) | `7d31d77` | 2026-12-14 |
| [20.1] | Add OpenTofu workload profiles (`docker`/`db`/`base`, UFW, swap) and `vm-provision` skill | `f2d89dc` | 2026-12-13 |
| [19.1] | Support monorepo stack subdirectories in `remote/infra-agent-ctl` | `e1e3681` | 2026-12-09 |
| [18.3] | Zero-token CLI pre-check (`infra-agent-check`) for Hermes cron gates | `95851a4` | 2026-12-06 |
| [18.2] | Server-side log filtering (`since`, `errors_only`, `grep`) in `service_logs` and `stack_logs` | `14420a1` | 2026-12-06 |
| [18.1] | Fleet-wide read-only tools (`fleet_triage`, `fleet_updates`) | `14420a1` | 2026-12-06 |
| [17.1] | Local JSONL audit logging (`INFRA_AGENT_AUDIT_LOG`) and `audit_summary` tool | `7495cbe` | 2026-12-06 |
| [16.2] | Ephemeral workstation registry auth for `stack_apply` (`pull` / `pull-up`) | `4540e9e` | 2026-12-05 |
| [16.1] | Surface registry auth errors (`registry-no-auth` and `stack_apply` hints) | `b9fdec3` | 2026-12-05 |

## [v0.1.0] - 2026-12-03

| Task | Title | Commit(s) | Date |
|---|---|---|---|
| [15.3] | Add blind-pipe `.env` provisioning (`stack_env_set` / `stack-env-set`) | `ccd7909` | 2026-12-03 |
| [15.2] | Auto-register bootstrapped stacks in `hosts.generated.yaml` | `8711a3b` | 2026-12-03 |
| [15.1] | Add global operation modes via `INFRA_AGENT_MODE` | `d1969f8` | 2026-12-03 |
| [14.1] | Standardize zero-key-on-VM git-bundle and GHCR deployment workflows | `6be1715` | 2026-12-03 |
| [13.2] | Scaffold OpenTofu (`bpg/proxmox`) and cloud-init provisioning in `iac/proxmox/` | `6c413b8` | 2026-12-03 |
| [13.1] | Add read-only `pve_template_list` (and remote `pve-template-list`) for Proxmox template & storage inspection | `3463627` | 2026-12-03 |
| [12.1] | Add scoped `self_update` / `self-update` from pinned GitHub raw URL | `e512480` | 2026-12-03 |
| [11.1] | Add `stack_updates` (and remote `stack-updates`) for low-token batch drift detection | `21c93c9` | 2026-12-03 |
| [10.4] | Create `.agent/skills/project-deploy/SKILL.md` and register in `AGENTS.md` / READMEs | `e63b12f` | 2026-12-03 |
| [10.3] | Update `deploy/install-remote.sh`, docs, and contracts for managed stack roots and `stack_bootstrap` | `9294a45` | 2026-12-03 |
| [10.2] | Add named stack roots and `stack_bootstrap` (`git` + `compose`) | `c7f080a` | 2026-12-02 |
| [10.1] | Extend `stack_apply` with `build`, `up-build`, `deploy`, and guarded `down` | `af2bd98` | 2026-12-02 |
| [09.3] | Add local VM profile template and operational skills (`vm-onboarding`, `vm-safe-ops`) | `ba98fc2` | 2026-12-02 |
| [09.2] | Add Proxmox VM notes sync (`pve_notes_get` and `pve_notes_set`) | `cb0779c` | 2026-12-02 |
| [09.1] | Add Proxmox snapshot lifecycle (`pve_snapshot_list` and `pve_snapshot_action`) | `1c5bf54` | 2026-12-02 |
| [07.2] | Add batch remote dispatcher deployment script | `bac4985` | 2026-11-29 |
| [08.1] | Reduce token footprint in `service_triage` and `host_network` | `c2d3e83` | 2026-11-21 |
| [01.1] | Harden remote dispatcher triage, stack lookup, identifier validation, and readonly mode | `6b9e9c8` | 2026-11-21 |
| [01.2] | Harden local identifier validation, secret redaction, and HostConfig fields | `6b9e9c8` | 2026-11-21 |
| [01.3] | Fix fail-open in `allowed_units` and add configurable output truncation | `6b9e9c8` | 2026-11-21 |
| [02.1] | Migrate SSH calls to `asyncio` with hardening flags and actionable errors | `6b9e9c8` | 2026-11-21 |
| [02.2] | Add `ToolAnnotations` and `FastMCP` workflow instructions | `6b9e9c8` | 2026-11-21 |
| [02.3] | Add `stack_logs`, `unit_restart`, and enriched `vitals` tools | `6b9e9c8` | 2026-11-21 |
| [03.1] | Expand unit and integration tests for policy, MCP server, and remote dispatcher | `6b9e9c8` | 2026-11-21 |
| [02.4] | Reject `restart_units` on `sensitive` hosts at load; align `hosts.example.yaml` and README | `6b9e9c8` | 2026-11-21 |
| [02.5] | Add `containers_scope` to `list_hosts`; keep tail when truncating log output | `6b9e9c8` | 2026-11-21 |
| [02.6] | Add optional `role` / `tags` metadata to `HostConfig` and `list_hosts` | `6b9e9c8` | 2026-11-21 |
| [04.1] | Make `triage` Docker-optional and filter virtual filesystems in `vitals` | `6b9e9c8` | 2026-11-21 |
| [04.2] | Add read-only `unit_status` tool and failed-timer / OOM checks in `triage` | `6b9e9c8` | 2026-11-21 |
| [03.2] | Harden deploy scripts, update `README.md`, and configure `ruff` | `6b9e9c8` | 2026-11-21 |
| [05.1] | Add read-only `pve_status` tool and `pve-status` dispatcher command | `6b9e9c8` | 2026-11-21 |
| [05.2] | Add scoped `pve_guest_action` with two-sided `allowed_vmids` allowlist and `confirm` rules | `f2abfda` | 2026-11-21 |
| [06.1] | Add read-only `host_network` tool and `network-status` dispatcher command | `723c9c3` | 2026-11-21 |
| [06.2] | Add `docker_prune` tool and atomic `pull-up` action in `stack_apply` | `cb5e476` | 2026-11-21 |
| [07.1] | Add idempotent `--setup-user` to `deploy/install-remote.sh` | `942abad` | 2026-11-21 |
