# TASK.md — Current Task and Roadmap

> WHAT to do now. Detailed history lives in `git log`. User requests during conversation
> take precedence — report discrepancies before acting.

---

## Active Task

*(Idle — roadmap complete, awaiting the next task or release.)*

---

## Completed Tasks Log

| Task | Title | Commit(s) | Date |
|---|---|---|---|
| [02.4] | Flat Proxmox tag standard, `pve_tags_get`/`pve_tags_set`, `GUEST TAGS` summary in `pve_status`, OpenTofu `tofu` drift guard, MCP instructions, skills, ADR, and tests. | `9df67bd` | 2026-12-21 |
| [02.3] | OpenBao ephemeral SSH CA integration (`openbao.py` `sign_ssh_public_key`, `ssh.py` opt-in `INFRA_AGENT_SSH_CA_ROLE` tmpfs certs, `deploy/install-remote.sh --ca-pubkey`, `iac/proxmox/` `mcp_ssh_ca_public_key`, docs, ADR, and tests). | `430388c` | 2026-12-20 |
| [02.2] | Detached async build jobs (`async_job=True` + `stack_job_status`), `docker compose build` / `up -d --no-build` separation, `stack_plan` multi-service hint, policy/parity tests, docs, and ADR. | `095bde5` | 2026-12-20 |
| [02.1] | Optional `services` list scoping for `stack_apply`, `stack_sync`, `stack_deploy_app`, remote dispatcher, agent instructions/prompts/skill, docs, and tests. | `33f6d4e` | 2026-12-20 |

*(earlier history archived to `.agent/ARCHIVE.md` at `v0.2.0`)*

---

## Backlog (Upcoming, in priority order)

*(empty)*

---

## Release / Cycle Wrap-up (Not the next task)

Release/tag only with explicit human request. When triggered, the ID is `[99.1]`. Do not number feature, hygiene, or CI tasks as `99.x`. Do not calculate next task ID from this section.

---

## Future Backlog / Ideas (Unprioritized)

*(empty)*
