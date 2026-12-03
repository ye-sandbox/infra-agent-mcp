# TASK.md — Current Task and Roadmap

> WHAT to do now. Detailed history lives in `git log`. User requests during conversation
> take precedence — report discrepancies before acting.

---

## Active Task

### `[09.2]` Add Proxmox VM notes sync (`pve_notes_get` and `pve_notes_set`)

- [ ] Add `pve-notes-get <vmid>` (read-only, extracting only the `description:` line from `qm/pct config`) and `pve-notes-set <vmid>` (writable + `require_vmid_allowed`, reading UTF-8 Markdown from `stdin` capped at 16384 bytes) in `remote/infra-agent-ctl`.
- [ ] Add `check_pve_notes_set` in `src/infra_agent_mcp/policy.py` (refuse `sensitive`, require `vmid in allowed_vmids`, require `confirm=True` on `critical`, enforce 16384-byte UTF-8 cap, and fail closed if `redact_secrets(notes) != notes`).
- [ ] Extend `_run_remote` in `src/infra_agent_mcp/server.py` with optional `stdin_data: str | None = None`, and expose `pve_notes_get` (`_READ`, decoding `%0A`/URL-encoded description via `urllib.parse.unquote` before `redact_secrets()`) and `pve_notes_set` (`_WRITE`).
- [ ] Add unit and mocked integration tests in `tests/test_policy.py`, `tests/test_server.py`, and `tests/test_remote_ctl.py`.
- [ ] Update `.agent/NOTES.md`, `docs/adr/decisions.md`, `README.md`, and `README.pt-br.md` for the new VM notes contract.
- [ ] Run validation suite (`uv run pytest`, `uv run ruff check src tests`, `bash -n remote/infra-agent-ctl deploy/install-remote.sh deploy/update-all.sh`, `git diff --check`) and create an atomic Conventional Commit.

---

## Completed Tasks Log

| Task | Title | Commit(s) | Date |
|---|---|---|---|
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

- `[09.3]` Add local VM profile template (`profiles/TEMPLATE.md` + `.gitignore`) and operational skills (`.agent/skills/vm-onboarding/SKILL.md`, `.agent/skills/vm-safe-ops/SKILL.md`)

---

## Release / Cycle Wrap-up (Not the next task)

Release/tag only with explicit human request. When triggered, the ID is `[99.1]`. Do not number feature, hygiene, or CI tasks as `99.x`. Do not calculate next task ID from this section.

---

## Future Backlog / Ideas (Unprioritized)

*(empty)*
