# TASK.md — Current Task and Roadmap

> WHAT to do now. Detailed history lives in `git log`. User requests during conversation
> take precedence — report discrepancies before acting.

---

## Active Task

### [21.2] Enforce snapshot-before-mutate prerequisite (`pve_host` / `pve_vmid` / `snapshot_max_age_hours`)
- [ ] Add `pve_host`, `pve_vmid`, and `snapshot_max_age_hours` (default `2`) fields to `HostConfig` and `load_hosts` in `src/infra_agent_mcp/policy.py`
- [ ] Parse Proxmox `qm/pct listsnapshot` output (`agent-*` names and `snaptime`) in `src/infra_agent_mcp/parsers.py`
- [ ] Enforce recent `agent-*` snapshot prerequisite in `src/infra_agent_mcp/server.py` before `stack_sync`, `stack_apply` (`deploy`, `up-build`, `pull-up`), and `pve_guest_action` (`stop`, `reboot`)
- [ ] Add unit tests in `tests/test_policy.py` and `tests/test_server.py`, and document fields in `hosts.example.yaml` and `README.md`
- [ ] Run `uv run pytest`, `uv run ruff check src tests`, and `git diff --check`

---

## Completed Tasks Log

| Task | Title | Commit(s) | Date |
|---|---|---|---|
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

1. `[21.3]` Standardize structured `CHANGE_REQUEST` confirmation payload for `confirm=True` gates in `policy.py` and `server.py`
2. `[22.1]` Add `pve_snapshot_gc` (`agent-*` retention GC) in `remote/infra-agent-ctl` and `server.py`
3. `[22.2]` Add `stack_rollback` (`.infra-agent-prev` state capture & restore) in `remote/infra-agent-ctl` and `server.py`
4. `[22.3]` Add transactional rollout smoke check (`verify=True` with auto-rollback) in `server.py`
5. `[23.1]` Add scoped `journal_vacuum` command/tool in `remote/infra-agent-ctl` and `server.py`
6. `[23.2]` Add scoped `os_updates` and `os_security_upgrade` in `remote/infra-agent-ctl` and `server.py` (with snapshot gate & `vm-safe-ops` update)

---

## Release / Cycle Wrap-up (Not the next task)

Release/tag only with explicit human request. When triggered, the ID is `[99.1]`. Do not number feature, hygiene, or CI tasks as `99.x`. Do not calculate next task ID from this section.

---

## Future Backlog / Ideas (Unprioritized)

*(empty)*
