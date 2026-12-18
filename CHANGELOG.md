# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-18

### Added
- Fleet-wide parallel inspection (`fleet_triage`, `fleet_updates`), remote log filtering (`since`, `errors_only`, `grep`) on `service_logs` and `stack_logs`, `service_triage(with_logs=True)`, and `stack_discover`.
- Zero-token CLI cron pre-check (`infra-agent-check`) with state diffing and cooldown, plus local metadata-only JSONL audit logging (`INFRA_AGENT_AUDIT_LOG`) and `audit_summary`.
- Transactional rollout and rollback tooling: `stack_rollback` with `.infra-agent-prev` state/image capture, `verify=True` rollout smoke checks with auto-rollback on `stack_apply` and `stack_sync`, and unified `stack_deploy_app`.
- Scoped host maintenance and Proxmox lifecycle tools: `journal_vacuum`, `os_updates`, `os_security_upgrade`, `pve_snapshot_gc` (`agent-*` retention pruning), bounded `host_exec` via `stdin`, and `host_register` (`hosts.generated.yaml`).
- Ephemeral workstation registry auth (`with-auth`) piped over `stdin` to `/dev/shm` for `stack_apply` (`pull` / `pull-up`), plus `registry-no-auth` diagnostics and monorepo stack subdirectory resolution in `remote/infra-agent-ctl`.
- Read-only MCP resources (`infra://hosts`, `infra://profiles/{host}`, `infra://audit/summary`) and reusable prompts (`triage_fleet`, `safe_stack_deploy`).
- OpenTofu Proxmox workload profiles (`docker`/`db`/`base`), LXC provisioning (`iac/proxmox/lxcs.tf`, `setup-lxc.sh`) with AI/Ollama bootstrap support, and `vm-provision` skill.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`), cross-boundary contract parity tests (`tests/test_contract_parity.py`), and modularized `redaction.py`, `ssh.py`, and `parsers.py`.

### Changed
- Added permissive facilitator policy behavior alongside `maintenance_windows`, recent `agent-*` snapshot prerequisites (`pve_host`, `pve_vmid`, `snapshot_max_age_hours`), and structured `CHANGE_REQUEST` payloads on `confirm=True` gates.

### Security
- Enforced cross-boundary validation parity for `journal_vacuum`, `pve_snapshot_gc`, `host_exec`, and log filter parameters across `policy.py` and `remote/infra-agent-ctl`, keeping sensitive payloads (`DOCKER_CONFIG`, `host_exec` scripts) off `$SSH_ORIGINAL_COMMAND` and `syslog`.

## [0.1.0] - 2026-12-03

### Added
- Least-privilege FastMCP stdio server (`infra-agent-mcp`) and SSH `ForceCommand` Bash dispatcher (`remote/infra-agent-ctl`) with `operational`, `critical`, and `sensitive` host tiers and `INFRA_AGENT_MODE` global operation modes (`observer`, `supervised`, `standard`, `autonomous`).
- Read-only host, Docker, systemd, network, and Proxmox inspection tools: `list_hosts`, `host_vitals`, `service_triage`, `service_logs`, `unit_status`, `host_network`, `stack_logs`, `stack_plan`, `stack_updates`, `pve_status`, `pve_template_list`, `pve_snapshot_list`, and `pve_notes_get`.
- Policy-gated operational tools: `stack_apply`, `stack_bootstrap` (`git`, `bundle`, `compose`), `stack_sync` (zero-key-on-VM git-bundle sync), `stack_env_set` (blind-pipe `.env` provisioning), `unit_restart`, `docker_prune`, `pve_guest_action`, `pve_snapshot_action`, `pve_notes_set`, and `self_update`.
- Additive satellite inventory (`hosts.generated.yaml`) for auto-registering bootstrapped stacks.
- Remote installation and batch-update scripts (`deploy/install-remote.sh`) and OpenTofu Proxmox cloud-init scaffolding (`iac/proxmox/`).
- Operational skills (`vm-onboarding`, `vm-safe-ops`, `project-deploy`) and VM profile template.

### Security
- Strict cross-boundary identifier, VMID, snapshot name, and path allowlist validation in `policy.py` and `remote/infra-agent-ctl`.
- Automatic secret redaction and output truncation on remote output, plus fail-closed secret checks on inline `compose_yaml` and `pve_notes_set` payloads.
- Hardened SSH transport (`BatchMode=yes`, `ClearAllForwardings=yes`, `ConnectTimeout=5`, bounded timeouts) and `stdin`-piped transport for `.env`, bundles, compose files, and VM notes.
