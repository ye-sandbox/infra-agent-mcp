# TASK.md — Current Task and Roadmap

> WHAT to do now. Detailed history lives in `git log`. User requests during conversation
> take precedence — report discrepancies before acting.

---

## Active Task

### `[15.2]` Post-Bootstrap Stack Auto-Registration (`hosts.generated.yaml`)
- [ ] Add `hosts.generated.yaml` to `.gitignore`
- [ ] Update `load_hosts()` in `src/infra_agent_mcp/policy.py` to perform additive-only merge of `allowed_stacks` and `stack_repos` from `hosts.generated.yaml` alongside `config_path`
- [ ] Enforce invariants: satellite file MUST NEVER modify `tier`, `ssh_host`, `allowed_stack_roots`, `allowed_repo_prefixes`, or add anything to `sensitive` hosts
- [ ] Add `register_bootstrapped_stack()` in `policy.py` and invoke it on successful `stack_bootstrap` in `server.py` (in `standard`/`autonomous`, or `supervised` with `confirm=True`)
- [ ] Add unit tests in `tests/test_policy.py` and `tests/test_server.py`

---

## Completed Tasks Log

| Task | Title | Commit(s) | Date |
|---|---|---|---|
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

---

## Backlog (Upcoming, in priority order)

*(empty)*

---

## Release / Cycle Wrap-up (Not the next task)

Release/tag only with explicit human request. When triggered, the ID is `[99.1]`. Do not number feature, hygiene, or CI tasks as `99.x`. Do not calculate next task ID from this section.

---

## Future Backlog / Ideas (Unprioritized)

*(empty)*
