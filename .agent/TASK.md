# TASK.md — Current Task and Roadmap

> WHAT to do now. Detailed history lives in `git log`. User requests during conversation
> take precedence — report discrepancies before acting.

---

## Active Task

### `[10.1]` Extend `stack_apply` with `build`, `up-build`, `deploy`, and guarded `down`

- [ ] Extend `check_stack_apply()` in `src/infra_agent_mcp/policy.py` to accept `build`, `up-build`, `deploy`, and `down` (alongside `pull`, `up`, `restart`, `pull-up`): refuse `sensitive`, require `confirm=True` on `critical`, and always require `confirm=True` for `down` on all non-`sensitive` tiers.
- [ ] Extend `_run_remote()` in `src/infra_agent_mcp/server.py` with an optional `timeout_s` parameter (default `60`, using `180` for `build`/`up-build`/`deploy`), and update `stack_apply` `Literal` type/docstring to support the new actions.
- [ ] Implement `build` (`docker compose config --quiet` -> `docker compose build`), `up-build` (`config --quiet` -> `up -d --build` -> `ps`), `deploy` (`git pull --ff-only` with optional `/etc/infra-agent-ctl/git_deploy_key` via `GIT_SSH_COMMAND` -> `config --quiet` -> `up -d --build` -> `ps`), and `down` (`docker compose down`, never `-v`/`--volumes`/`--rmi`) in `remote/infra-agent-ctl`.
- [ ] Add unit and mocked integration tests in `tests/test_policy.py`, `tests/test_server.py`, and `tests/test_remote_ctl.py` covering new actions, `down` `confirm=True` gate and no-`-v` invariant, `deploy` `--ff-only` + optional deploy key, `sensitive`/`readonly` denials, and extended timeout wiring.
- [ ] Run validation suite (`uv run pytest`, `uv run ruff check src tests`, `bash -n remote/infra-agent-ctl deploy/install-remote.sh deploy/update-all.sh`, `git diff --check`) and create an atomic Conventional Commit.

---

## Completed Tasks Log

| Task | Title | Commit(s) | Date |
|---|---|---|---|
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

- `[10.2]` Add named stack roots (`/etc/infra-agent-ctl/roots.conf` + `allowed_stack_roots` / `allowed_repo_prefixes` in `hosts.yaml` and `policy.py`) and `stack_bootstrap` (`git` clone with `repos.conf` prefix allowlist + `compose` over `stdin` with fail-closed secret check, `docker compose config --quiet` gate, rollback cleanup on failure, and `.env.example` check)
- `[10.3]` Update `deploy/install-remote.sh` (`--roots`, `--repos`, `--deploy-key`), `hosts.example.yaml`, `README.md`, `README.pt-br.md`, `.agent/NOTES.md`, and `docs/adr/decisions.md` for managed stack roots and `stack_bootstrap`
- `[10.4]` Create `.agent/skills/project-deploy/SKILL.md` (and register in `AGENTS.md` / READMEs) for lightweight agents to safely deploy and verify new projects onto target VMs using `infra-agent-mcp`

---

## Release / Cycle Wrap-up (Not the next task)

Release/tag only with explicit human request. When triggered, the ID is `[99.1]`. Do not number feature, hygiene, or CI tasks as `99.x`. Do not calculate next task ID from this section.

---

## Future Backlog / Ideas (Unprioritized)

*(empty)*
