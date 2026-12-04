# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
