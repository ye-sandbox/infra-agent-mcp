# TASK.md — Current Task and Roadmap

> WHAT to do now. Detailed history lives in `git log`. User requests during conversation
> take precedence — report discrepancies before acting.

---

## Active Task

- **[24.3] Simple Read-Only MCP Resources and Prompts**
  - [ ] Add `@mcp.resource(...)` endpoints (`infra://hosts`, `infra://profiles/{host}`, `infra://audit/summary`) in `src/infra_agent_mcp/server.py`
  - [ ] Add `@mcp.prompt(...)` workflows (`triage_fleet`, `safe_stack_deploy`) in `src/infra_agent_mcp/server.py`
  - [ ] Add unit tests in `tests/test_server.py` covering resources (including traversal rejection, missing profile, secret redaction) and prompts
  - [ ] Update `README.md`, `README.pt-br.md`, and `.agent/NOTES.md`, then run all DoD checks and commit atomically

---

## Completed Tasks Log

| Task | Title | Commit(s) | Date |
|---|---|---|---|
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
*(prior entries archived to `.agent/ARCHIVE.md` at `v0.1.0`)*

---

## Backlog (Upcoming, in priority order)

*(empty)*

---

## Release / Cycle Wrap-up (Not the next task)

Release/tag only with explicit human request. When triggered, the ID is `[99.1]`. Do not number feature, hygiene, or CI tasks as `99.x`. Do not calculate next task ID from this section.

---

## Future Backlog / Ideas (Unprioritized)

*(empty)*
