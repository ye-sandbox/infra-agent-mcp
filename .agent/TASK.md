# TASK.md — Current Task and Roadmap

> WHAT to do now. Detailed history lives in `git log`. User requests during conversation
> take precedence — report discrepancies before acting.

---

## Active Task

*(none — backlog is empty; awaiting next roadmap item or release `[99.1]`)*

---

## Completed Tasks Log

| Task | Title | Commit(s) | Date |
|---|---|---|---|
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
