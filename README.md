# infra-agent-mcp

Least-privilege **FastMCP server** and **SSH `ForceCommand` dispatcher** for AI agents to inspect and safely operate Linux and Docker hosts.

**[English](README.md)** | **[Português (Brasil)](README.pt-br.md)**

![Python 3.11+](https://img.shields.io/badge/python-%3E%3D3.11-blue)
![FastMCP](https://img.shields.io/badge/MCP-FastMCP-black)
![Ruff](https://img.shields.io/badge/lint-ruff-261230)

---

## Overview

`infra-agent-mcp` decouples AI agent tool calls from remote host shell access using a two-layer security boundary: a local **FastMCP** stdio server ([`src/infra_agent_mcp/server.py`](src/infra_agent_mcp/server.py)) that enforces host tiers and redacts secrets, paired with a remote Bash dispatcher ([`remote/infra-agent-ctl`](remote/infra-agent-ctl)) pinned via SSH `ForceCommand`.

- **Fail-closed policy enforcement:** All hosts, stacks, systemd units, and actions are validated against [`hosts.example.yaml`](hosts.example.yaml) / `hosts.yaml` in [`src/infra_agent_mcp/policy.py`](src/infra_agent_mcp/policy.py) before any SSH process is spawned.
- **Cross-boundary identifier validation:** Both local Python and remote Bash enforce `^[a-zA-Z0-9][a-zA-Z0-9._-]*$` (and reject `..`) to prevent shell injection and CLI flag injection.
- **Context & secret protection:** Log queries are bounded (`1..500` lines), remote outputs pass through regex secret redaction (preserving key names), and responses are truncated at `32000` characters by default (`INFRA_AGENT_MAX_OUTPUT_CHARS`).
- **Remote defense in depth:** `infra-agent-ctl` rejects interactive shells, logs every invocation to `syslog`, maps stacks via literal `awk` lookups in `/etc/infra-agent-ctl/stacks.conf`, and supports `/etc/infra-agent-ctl/mode` (`readonly`).

## Architecture

```mermaid
flowchart LR
    Agent["MCP Client / AI Agent"] -->|"stdio (FastMCP)"| Server["infra-agent-mcp (server.py)"]
    Server -->|"Validate tier & allowlists"| Policy["Policy & Redaction (policy.py)"]
    Policy -->|"ssh -T BatchMode=yes (60s timeout)"| SSH["OpenSSH ForceCommand"]
    SSH -->|"SSH_ORIGINAL_COMMAND"| Ctl["infra-agent-ctl (root)"]
    Ctl -->|"Read allowlist / mode"| Conf["/etc/infra-agent-ctl/stacks.conf & mode"]
    Ctl -->|"Scoped ops"| Host["Docker / systemd / journald"]
```

## Quickstart

### Prerequisites

- Python `>= 3.11` and `uv`
- OpenSSH client (`ssh`) with key-based authentication configured in `~/.ssh/config`
- Remote Linux host with `sudo`, `docker` (with Compose v2), and `systemd` / `journalctl`

### Local setup

```bash
cp hosts.example.yaml hosts.yaml
uv sync --extra dev
uv run pytest
```

### Remote host setup

1. Install the dispatcher and optional allowlists/deploy key over SSH `stdin`:

```bash
deploy/install-remote.sh admin@host stacks.conf [vmids.conf] [--roots roots.conf] [--repos repos.conf] [--deploy-key deploy_key]
```

`/etc/infra-agent-ctl/stacks.conf` maps stack identifiers to absolute Compose directories (`name=/absolute/path`, one per line):

```ini
my-app=/opt/stacks/my-app
monitoring=/opt/stacks/monitoring
```

For `stack_bootstrap`, `--roots` pushes `/etc/infra-agent-ctl/roots.conf` (`name=/absolute/parent/dir`, one per line), `--repos` pushes `/etc/infra-agent-ctl/repos.conf` (allowed `repo_url` prefixes, one per line), and `--deploy-key` optionally installs `/etc/infra-agent-ctl/git_deploy_key` (`0600` `root:root`) for legacy VM-side `stack_apply(action="deploy")` and `stack_bootstrap(source="git")`. When using the zero-key `stack_bootstrap(source="bundle")` and `stack_sync` workflow, no Git keys are needed on target VMs.

2. Provision the dedicated `ai-agent` user, `/etc/sudoers.d/ai-agent` (from [`deploy/sudoers-ai-agent.example`](deploy/sudoers-ai-agent.example), validated with `visudo -cf`) and a locked-down `~ai-agent/.ssh/authorized_keys` in one idempotent step. Pass a local public-key file; re-running replaces the key rather than appending:

```bash
deploy/install-remote.sh admin@host --setup-user ~/path/to/mcp-agent.pub [--readonly]
# Or trust OpenBao ephemeral SSH CA certificates solely for ai-agent (Phase 2):
deploy/install-remote.sh admin@host --ca-pubkey ~/path/to/openbao_user_ca.pub [--readonly]
```

The resulting `authorized_keys` entry is:

```text
command="sudo -n /usr/local/bin/infra-agent-ctl",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty ssh-ed25519 AAAA... mcp-agent
```

`--readonly` also writes `/etc/infra-agent-ctl/mode` (see step 3).

3. Optional — enforce read-only mode at the remote host level (blocks `stack-apply`, `stack-sync`, `stack-bootstrap`, `unit-restart`, `docker-prune`, `journal-vacuum`, `pve-guest`, `pve-snapshot`, `pve-notes-set`, and `pve-tags-set`):

```bash
echo readonly | sudo tee /etc/infra-agent-ctl/mode
```

4. Optional — batch-update `/usr/local/bin/infra-agent-ctl` across multiple hosts using [`deploy/update-all.sh`](deploy/update-all.sh) (keep target files such as `deploy/targets.conf` gitignored):

```bash
deploy/update-all.sh --dry-run admin@host1 admin@host2
deploy/update-all.sh --targets deploy/targets.conf
```

## Configuration

### Environment Variables

| Variable | Description | Default | Required |
|---|---|---|---|
| `INFRA_AGENT_HOSTS` | Path to the YAML host inventory and tier policy file | `hosts.yaml` | No |
| `INFRA_AGENT_MODE` | Global operation mode: `observer` (read-only), `supervised` (require `confirm=True` on all mutations), `standard` (per-tier defaults), `autonomous` (auto-registers bootstrapped stacks while preserving `[P0]` guardrails) | `standard` | No |
| `INFRA_AGENT_MAX_OUTPUT_CHARS` | Maximum character length returned per remote command before truncation | `32000` | No |
| `INFRA_AGENT_AUDIT_LOG` | Path to local metadata-only JSONL audit log (`off`/`0`/`false` disables) | `<hosts_dir>/audit.jsonl` | No |
| `INFRA_AGENT_CHECK_STATE` | Default state file path for `infra-agent-check` zero-token cron gate | `<hosts_dir>/check_state.json` | No |
| `INFRA_AGENT_CHECK_COOLDOWN` | Seconds before `infra-agent-check` re-alerts on unchanged active findings | `21600` | No |
| `BAO_ADDR` | Optional OpenBao HTTPS URL (e.g. `https://bao.homelab.yegear.dev`) for in-memory AppRole secret injection | *(unset)* | No |
| `BAO_ROLE_ID` | OpenBao AppRole `role_id` (requires `BAO_ADDR` and `BAO_SECRET_ID`) | *(unset)* | No |
| `BAO_SECRET_ID` | OpenBao AppRole `secret_id` (held strictly in memory; never passed to LLMs) | *(unset)* | No |
| `BAO_CACERT` | Optional CA bundle path for private OpenBao TLS endpoints (e.g. `https://10.10.10.1:8200`) | *(unset)* | No |
| `BAO_NAMESPACE` | Optional OpenBao namespace header (`X-Vault-Namespace`) | *(unset)* | No |
| `INFRA_AGENT_SSH_CA_ROLE` | Opt-in OpenBao SSH signing role (e.g. `infra-agent-mcp`) enabling ephemeral ED25519 certs instead of static SSH keys | *(unset)* | No |
| `INFRA_AGENT_SSH_CA_MOUNT` | OpenBao SSH secrets engine mount path when `INFRA_AGENT_SSH_CA_ROLE` is set | `ssh-client-signer` | No |
| `INFRA_AGENT_SSH_CA_TTL` | Requested SSH certificate TTL (`<N><s\|m\|h>`) | `5m` | No |
| `INFRA_AGENT_SSH_CA_PRINCIPAL` | Principal requested on signed SSH certificates (restricted by `/etc/ssh/auth_principals/ai-agent`) | `ai-agent` | No |

### Host Inventory (`hosts.yaml`)

See [`hosts.example.yaml`](hosts.example.yaml) for a complete template. Each host entry under `hosts:` supports:

| Field | Description | Default |
|---|---|---|
| `ssh_host` | SSH host alias from `~/.ssh/config` (`BatchMode=yes` required) | *(required)* |
| `tier` | Risk tier: `operational`, `critical`, or `sensitive` | `sensitive` |
| `allowed_stacks` | List of Compose stack names permitted for `stack_plan`, `stack_updates`, `stack_logs`, `stack_sync`, `stack_apply` | `[]` |
| `allowed_stack_roots` | List of named stack parent roots permitted for `stack_bootstrap`; must also exist in remote `/etc/infra-agent-ctl/roots.conf` (rejected at load on `sensitive` hosts) | `[]` |
| `allowed_repo_prefixes` | List of Git URL prefixes permitted for `stack_bootstrap(source="git"\|"bundle")` and `stack_sync`; for `source="git"` must also match remote `/etc/infra-agent-ctl/repos.conf` (rejected at load on `sensitive` hosts) | `[]` |
| `stack_repos` | Optional mapping of `stack -> repo_url` (validated against `allowed_stacks` and `allowed_repo_prefixes`; rejected on `sensitive` hosts) used as the default repo for `stack_sync` and local `stack_updates` drift checks | `{}` |
| `allowed_units` | List of systemd units permitted for `service_logs` (`source="journal"`) and `unit_status` | `[]` |
| `allowed_containers` | List of Docker containers permitted for `service_logs` (`[]` = any container; `list_hosts` reports this as `containers_scope: "any"`) | `[]` |
| `role` | Optional free-text label shown in `list_hosts` (informational, not used by policy) | `""` |
| `tags` | Optional list of labels shown in `list_hosts` (informational, not used by policy) | `[]` |
| `allowed_vmids` | Proxmox VMIDs (100..999999999) permitted for `pve_guest_action`, `pve_snapshot_action`, `pve_notes_set`, and `pve_tags_set`; must also be listed in remote `/etc/infra-agent-ctl/vmids.conf` (rejected at load on `sensitive` hosts) | `[]` |
| `restart_units` | List of systemd units permitted for `unit_restart` (rejected at load on `sensitive` hosts) | `[]` |
| `maintenance_windows` | Optional list of 24h `HH:MM-HH:MM` windows (supports midnight wrap); outside these windows, mutations require `confirm=True` (rejected at load on `sensitive` hosts) | `[]` |
| `timezone` | IANA timezone used to evaluate `maintenance_windows` | `America/Sao_Paulo` |
| `pve_host` | Optional Proxmox host alias (paired with `pve_vmid`); enforces a recent `agent-*` snapshot before `stack_sync` and `stack_apply` (`deploy`, `up-build`, `pull-up`) (rejected at load on `sensitive` hosts) | `""` |
| `pve_vmid` | Optional Proxmox VMID (`100..999999999`, paired with `pve_host`) checked via `pve-snapshot-list` | `null` |
| `snapshot_max_age_hours` | Maximum age (in hours) of the latest `agent-*` snapshot required before `stack_sync`, `stack_apply` (`deploy`/`up-build`/`pull-up`), and `pve_guest_action` (`stop`/`reboot`) | `2` |

### Tier Policy Matrix

| Tier | Read & Triage Tools | `stack_apply` / `stack_sync` / `stack_bootstrap` / `unit_restart` / `docker_prune` |
|---|---|---|
| `operational` | Allowed | Allowed on allowlisted targets |
| `critical` | Allowed | Allowed on allowlisted targets with `confirm=True` |
| `sensitive` | Allowed | Refused (read-only) |

When a `confirm=True` gate blocks an unconfirmed mutation (`always_confirm`, `critical` tier, `supervised` mode, or outside `maintenance_windows`), `PolicyError` includes a machine-parseable `CHANGE_REQUEST: {...}` JSON line with `type`, `tool`, `host`, `tier`, `mode`, `target`, `action`, `reason`, `review_tool`, and `confirm_param`.

## Usage

### MCP Client Configuration

Add `infra-agent-mcp` to your MCP client configuration:

```json
{
  "mcpServers": {
    "infra-agent": {
      "command": "uv",
      "args": ["--directory", "/path/to/infra-agent-mcp", "run", "infra-agent-mcp"],
      "env": {
        "INFRA_AGENT_HOSTS": "/path/to/infra-agent-mcp/hosts.yaml",
        "INFRA_AGENT_MAX_OUTPUT_CHARS": "32000"
      }
    }
  }
}
```

### MCP Tools Reference

| Tool | Annotation | Parameters | Remote Subcommand |
|---|---|---|---|
| `list_hosts` | Read-only | *(none)* | *(local YAML)* |
| `audit_summary` | Read-only | `since_hours=168`, `host=""` | *(local JSONL)* |
| `host_vitals` | Read-only | `host: str` | `vitals` |
| `os_updates` | Read-only | `host: str` | `os-updates` (read-only `apt-get -s -q upgrade`, `/var/run/reboot-required`, `needrestart -b -r l`) |
| `service_triage` | Read-only | `host: str`, `verbose=False` | `triage [verbose]` |
| `fleet_triage` | Read-only | `hosts: list[str] \| None = None`, `verbose=False` | `triage [verbose]` *(parallel across hosts)* |
| `unit_status` | Read-only | `host`, `unit` | `unit-status` |
| `pve_status` | Read-only | `host: str` | `pve-status` (includes fast `GUEST TAGS` summary from `/etc/pve/{qemu-server,lxc}/*.conf`) |
| `pve_template_list` | Read-only | `host: str`, `storage: str = ""` | `pve-template-list [storage]` (VM templates via `qm` without `description`/`sshkeys`/`cipassword` + `pvesm list` `iso`/`vztmpl`/`images` separately) |
| `pve_snapshot_list` | Read-only | `host: str`, `vmid: int` | `pve-snapshot-list` |
| `pve_notes_get` | Read-only | `host: str`, `vmid: int` | `pve-notes-get` |
| `pve_tags_get` | Read-only | `host: str`, `vmid: int` | `pve-tags-get` |
| `host_network` | Read-only | `host: str`, `include_firewall=False` | `network-status [firewall]` |
| `service_logs` | Read-only | `host`, `target`, `source="docker"\|"journal"`, `lines=50`, `since=""`, `errors_only=False`, `grep=""` | `docker-logs` / `journal` *(with optional remote filtering)* |
| `stack_logs` | Read-only | `host`, `stack`, `lines=100`, `since=""`, `errors_only=False`, `grep=""` | `stack-logs` *(with optional remote filtering)* |
| `stack_plan` | Read-only | `host`, `stack` | `stack-plan` *(includes multi-service `services=[...]` hint when >1 service)* |
| `stack_job_status` | Read-only | `host`, `job_id`, `lines=80` | `stack-job-status` *(status + tail log for async `stack_apply`/`stack_sync` jobs; `lines` 1..500)* |
| `stack_updates` | Read-only | `host`, `check_registry=False` | `stack-updates <offline\|registry> ...` (compact TSV drift/sync table across `allowed_stacks`; resolves `no-auth(<sha>)` locally via `stack_repos`; `180s` timeout if `check_registry=True`) |
| `fleet_updates` | Read-only | `hosts: list[str] \| None = None`, `check_registry=False` | `stack-updates` *(parallel consolidated TSV across hosts)* |
| `stack_apply` | Destructive | `host`, `stack`, `action="pull"\|"up"\|"restart"\|"pull-up"\|"build"\|"up-build"\|"deploy"\|"down"`, `confirm=False`, `verify=False`, `services=None`, `async_job=False` | `stack-apply` (`build` separated from `up -d --no-build`; `async_job=True` detaches `build`/`up-build`/`deploy` and returns `JOB_ID` for `stack_job_status`; optional `services` list scopes `docker compose` to specific services, rejected with `down`; `down` never drops volumes and always requires `confirm=True`; captures `.infra-agent-prev` before mutating; `verify=True` sync-only auto-triggers `stack-rollback` on failure) |
| `stack_sync` | Destructive | `host`, `stack`, `branch="main"`, `repo_url=""`, `build=True`, `confirm=False`, `verify=False`, `services=None`, `async_job=False` | `stack-sync` (creates local git bundle max 50 MiB, pipes over `stdin`, `merge --ff-only`, captures `.infra-agent-prev`, separates `build` from `up -d --no-build`; `async_job=True` detaches `build` and returns `JOB_ID` for `stack_job_status`; optional `services` list scopes rebuild/recreate when `build=True`; `verify=True` sync-only auto-triggers `stack-rollback` on failure) |
| `stack_rollback` | Destructive | `host`, `stack`, `confirm=False` | `stack-rollback` (restores `.infra-agent-prev` git HEAD & container image tags and runs `docker compose up -d`; always requires `confirm=True`) |
| `stack_bootstrap` | Destructive | `host`, `root`, `stack`, `source="git"\|"bundle"\|"compose"`, `repo_url=""`, `compose_yaml=""`, `confirm=False`, `branch="main"` | `stack-bootstrap` (`180s` timeout; clones repo, pipes local git bundle max 50 MiB, or writes `docker-compose.yml` via `stdin` max 64 KB, validates, registers in `stacks.conf` + `hosts.generated.yaml`, rolls back on failure) |
| `stack_discover` | Read-only | `host` | `stack-discover` (discovers stacks from `stacks.conf`, `docker compose ls -a`, and `roots.conf`) |
| `stack_env_set` | Destructive | `host`, `stack`, `env_file=""`, `bao_path=""`, `confirm=False` | `stack-env-set` (blind-pipes local `.env` or OpenBao KV v2 `secret/...` over `stdin` max 64 KB, atomically writes `0600` `.env`, returns only `KEY=[SET]`) |
| `stack_deploy_app` | Destructive | `host`, `stack`, `root=""`, `source="git"`, `repo_url=""`, `compose_yaml=""`, `branch="main"`, `env_file=""`, `bao_path=""`, `action="up-build"`, `verify=True`, `confirm=False`, `services=None` | Unified 1-call workflow: optional `stack_bootstrap` + optional `stack_env_set` (from `env_file` or `bao_path`) + `stack_apply` (optional `services`) + optional `verify` |
| `docker_prune` | Destructive | `host`, `confirm=False` | `docker-prune` (dangling images and build cache only) |
| `journal_vacuum` | Destructive | `host`, `vacuum_time=""`, `vacuum_size=""`, `confirm=False` | `journal-vacuum` (bounded `--vacuum-time` `1h..8760h`/`1d..365d`/`1w..52w` and/or `--vacuum-size` `10M..102400M`/`1G..100G`) |
| `os_security_upgrade` | Destructive | `host`, `confirm=False` | `os-security-upgrade` (`180s` timeout; `apt-get update` + `unattended-upgrade -v` security-only upgrade; requires recent `agent-*` snapshot if PVE-backed) |
| `pve_guest_action` | Destructive | `host`, `vmid`, `action="start"\|"stop"\|"reboot"`, `confirm=False` | `pve-guest` |
| `pve_snapshot_action` | Destructive | `host`, `vmid`, `action="create"\|"rollback"\|"delete"`, `name`, `confirm=False` | `pve-snapshot` (`create`/`delete` require `agent-` prefix) |
| `pve_snapshot_gc` | Destructive | `host`, `vmid`, `keep=3`, `confirm=False` | `pve-snapshot-gc` (prunes older `agent-*` snapshots keeping newest `1..50`; always requires `confirm=True`) |
| `pve_notes_set` | Destructive | `host`, `vmid`, `notes: str`, `confirm=False` | `pve-notes-set` (`stdin`, max 16 KB, fails closed on secrets) |
| `pve_tags_set` | Destructive | `host`, `vmid`, `tags: list[str]`, `mode="merge"\|"replace"\|"remove"`, `confirm=False` | `pve-tags-set` (flat lowercase tags, max 12 / 40 chars; `replace` and `tofu`-tagged guests require `confirm=True`) |
| `unit_restart` | Destructive | `host`, `unit`, `confirm=False` | `unit-restart` |
| `host_exec` | Destructive | `host`, `command`, `timeout_s=30`, `confirm=False`, `stack=""`, `tail_lines=0` | `host-exec` (bounded bash via `stdin` max 16 KB, timeout `1..180s`, optional `stack` dir and `tail_lines`, redacted output) |
| `host_register` | Destructive | `name`, `ssh_host`, `tier="operational"`, `pve_host=""`, `pve_vmid=0`, `role=""` | Registers a newly provisioned VM/host in `hosts.generated.yaml` |
| `self_update` | Destructive | `host`, `confirm=False` | `self-update` (downloads `remote/infra-agent-ctl` from pinned GitHub raw URL, validates `bash -n`, atomically replaces; requires `confirm=True`) |

### MCP Resources & Prompts

**Read-only Resources:**

| URI | MIME Type | Description |
|---|---|---|
| `infra://hosts` | `application/json` | Sanitized summary of configured hosts, tiers, `INFRA_AGENT_MODE`, and allowlisted stacks/units/VMIDs/roots (no `ssh_host` or credentials) |
| `infra://profiles/{host}` | `text/markdown` | Reads `profiles/<host>.md` confined to `profiles/`, with secret redaction and output truncation |
| `infra://audit/summary` | `text/plain` | Recent local MCP tool invocation summary from `INFRA_AGENT_AUDIT_LOG` |

**Reusable Prompts:**

| Prompt | Arguments | Workflow |
|---|---|---|
| `triage_fleet` | `hosts=""` | Read-only triage: `list_hosts` -> `fleet_triage` -> filtered `service_logs` / `stack_logs` |
| `safe_stack_deploy` | `host`, `stack`, `services=""` | Tier-aware deploy: `stack_plan` -> `stack_updates` -> `stack_sync` or `stack_apply(verify=True)` (scoping `services=[...]` when only specific services changed; respecting `CHANGE_REQUEST`) -> `stack_logs` |

### Zero-Token Cron Pre-Check (`infra-agent-check`)

For scheduled agent pipelines (such as Hermes Agent cron gates), `infra-agent-check` inspects the fleet deterministically with **0 LLM tokens** and outputs `{"wakeAgent": false}` when nothing actionable changed, or a compact secret-redacted JSON diff when new failures, stack drift, or new listening sockets appear:

```bash
# Seed current state as baseline without waking the agent
uv run infra-agent-check --hosts /opt/infra-agent-mcp/hosts.yaml --network --init-baseline

# Run hourly cron gate (emits {"wakeAgent": false} unless new/recurring issues appear)
uv run infra-agent-check --hosts /opt/infra-agent-mcp/hosts.yaml --network
```

### Deployment Workflows

1. **Zero-Key-on-VM Local Bundle (default for VM-built repos without GHCR):**
   - Bootstrap with `stack_bootstrap(..., source="bundle", repo_url=...)` and configure `stack_repos` in `hosts.yaml`.
   - Check drift with `stack_updates` (resolves `no-auth(<sha>)` locally via `stack_repos`), validate with `stack_plan`, and deploy updates via `stack_sync(host, stack, branch="main", build=True)` — no GitHub deploy keys or PATs on the VM.
2. **GHCR / Registry (projects with prebuilt CI images):**
   - Bootstrap with `stack_bootstrap(..., source="compose", compose_yaml=...)`, check drift with `stack_updates(check_registry=True)`, validate with `stack_plan`, and deploy via `stack_apply(..., action="pull-up")`.
3. **Legacy VM Deploy Key (optional):**
   - Provision `/etc/infra-agent-ctl/git_deploy_key` via `--deploy-key`, bootstrap with `source="git"`, and update via `stack_apply(..., action="deploy")`.

### VM Profiles & Operational Skills

- **Local VM profiles (`profiles/TEMPLATE.md`):** Copy [`profiles/TEMPLATE.md`](profiles/TEMPLATE.md) to `profiles/<vm>.md` (gitignored via `profiles/*.md`) to maintain a compact, scrubbed operational card for each VM/LXC that syncs directly to Proxmox Notes via `pve_notes_set`.
- **Provisioning skill ([`.agent/skills/vm-provision/SKILL.md`](.agent/skills/vm-provision/SKILL.md)):** Guides PVE preflight (`pve_status`, `pve_template_list`) -> workload sizing & `profile` selection (`docker`, `db`, `base`) in `iac/proxmox/` -> human-approved `tofu plan`/`apply` -> `install-remote.sh` bootstrap + `vm-onboarding` handoff.
- **Onboarding skill ([`.agent/skills/vm-onboarding/SKILL.md`](.agent/skills/vm-onboarding/SKILL.md)):** Guides strictly read-only SSH triage of a new VM -> scrubbed `profiles/<vm>.md` + `pve_notes_set` -> optional `infra-agent-ctl` bootstrap (`deploy/install-remote.sh --setup-user`) and `hosts.yaml`/`stacks.conf` snippet generation.
- **Safe maintenance skill ([`.agent/skills/vm-safe-ops/SKILL.md`](.agent/skills/vm-safe-ops/SKILL.md)):** Guides snapshot-gated SSH maintenance (OS patching, CVE remediation, upgrades) -> load profile -> create `agent-<YYYYMMDD>-<slug>` snapshot -> apply with prompt-injection hygiene -> run smoke tests -> rollback on failure -> sync profile.
- **Project deploy skill ([`.agent/skills/project-deploy/SKILL.md`](.agent/skills/project-deploy/SKILL.md)):** Guides lightweight agents through preflight (`list_hosts`, `host_vitals`, `service_triage`) -> `stack_bootstrap` (`git` / `compose`) -> `stack_plan` & `stack_apply` (`deploy`, `up-build`, `pull-up`) -> verification (`stack_logs`, `service_triage`) -> rollback & cleanup rules.

### Proxmox VM Provisioning (`iac/proxmox/`)

Use [`iac/proxmox/`](iac/proxmox/README.md) (OpenTofu `>= 1.7` + `bpg/proxmox`) to provision cloud-init base templates (reserved VMIDs `9000+`) and Docker host VMs (reserved VMIDs `300..8999` with `lifecycle { prevent_destroy = true }`). Authentication uses `PROXMOX_VE_ENDPOINT` and `PROXMOX_VE_API_TOKEN` environment variables (never hardcoded secrets), and `.gitignore` excludes `.terraform/`, `*.tfstate`, `*.tfstate.*`, `*.tfplan`, and `*.tfvars` (keeping `*.tfvars.example`).

```bash
cd iac/proxmox
cp terraform.tfvars.example terraform.tfvars
tofu init
tofu plan -out=main.tfplan
# Obtain human approval after reviewing the plan before applying:
tofu apply main.tfplan
```

After provisioning, inspect templates/storages with `pve_template_list`, bootstrap `infra-agent-ctl` with `deploy/install-remote.sh --setup-user`, and complete onboarding with [`.agent/skills/vm-onboarding/SKILL.md`](.agent/skills/vm-onboarding/SKILL.md).

## Development

### Repository Layout

```text
infra-agent-mcp/
├── .agent/skills/           # Operational skills (vm-provision, vm-onboarding, vm-safe-ops, project-deploy)
├── deploy/                  # Remote installer, batch updater, and sudoers template
├── docs/adr/                # Architectural decision log
├── iac/proxmox/             # OpenTofu (bpg/proxmox) templates, VMs, and cloud-init config
├── profiles/                # VM profile template (profiles/*.md gitignored)
├── remote/                  # SSH ForceCommand bash dispatcher (infra-agent-ctl)
├── src/infra_agent_mcp/     # FastMCP server and policy enforcement
├── tests/                   # Unit and mocked integration tests
├── AGENTS.md                # Agent governance and invariants
├── hosts.example.yaml       # Example host inventory
└── pyproject.toml           # Dependencies, pytest, and ruff configuration
```

### Validation Commands

```bash
uv sync --extra dev
uv run pytest
uv run ruff check src tests
bash -n remote/infra-agent-ctl deploy/install-remote.sh deploy/update-all.sh
git diff --check
```

## License

Private / Internal
