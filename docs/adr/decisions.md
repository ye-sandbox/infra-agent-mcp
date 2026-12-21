---
author_type: human
author: Architecture Team
reviewed_by: Human Lead
date: 2026-11-21
status: accepted
type: architectural-decision-log
---

# Architectural Decisions Log

> **Progressive Disclosure:** Historical and cumulative decisions live here so AI agents do not load them into working context on every interaction.
> Active runtime contracts stay in [`.agent/NOTES.md`](../../.agent/NOTES.md).

---

## How to Record Architectural Decisions

1. When a substantive design decision or trade-off is approved, append it here chronologically.
2. Maintain decisions compact and falsifiable using the canonical schema below.
3. If an extraordinary architectural decision requires a massive specification or complex C4 diagrams, create an attachment at `docs/adr/ADR-XXX-<name>.md` and link it directly from the entry here.
4. In `.agent/NOTES.md`, maintain only **Active Contracts** and link to this file for background rationale.

---

## Cumulative Decisions

### [2026-11-21] Dual-Layer Enforcement (Local MCP Policy + Remote SSH ForceCommand)

- **Context:** AI agents need to inspect and operate Linux/Docker hosts without receiving general-purpose shell access or exposing host credentials.
- **Decision:** Enforce allowlists, risk tiers (`operational`, `critical`, `sensitive`), secret redaction, and output truncation locally in `infra_agent_mcp.policy` / `server.py`, and enforce a second independent boundary remotely via SSH `ForceCommand` in `remote/infra-agent-ctl` (strict identifier validation, `/etc/infra-agent-ctl/stacks.conf`, optional `/etc/infra-agent-ctl/mode` `readonly`, and `syslog` auditing).
- **Alternatives Considered:** Executing raw SSH commands from the MCP server with prompt-only guardrails (rejected: high blast radius on prompt injection or agent mistake).
- **Consequences:** Both layers must keep identifier validation (`_IDENT_RE` / `validate_ident`) and subcommand names synchronized.

### [2026-11-21] Two-Sided VMID Allowlist and Confirm Rule for Proxmox Guest Actions

- **Context:** `pve_guest_action` can interrupt VMs/LXC that host other workloads.
- **Decision:** Require the VMID in `allowed_vmids` (local policy) and in remote `/etc/infra-agent-ctl/vmids.conf` (missing file denies). `start` is direct on `operational` hosts; `stop`/`reboot` require `confirm=True` on every tier; `critical` requires it for all actions; `sensitive` is denied and rejects `allowed_vmids` at load.
- **Alternatives Considered:** Uniform tier rules matching `unit_restart` (rejected: allows unconfirmed `stop`).
- **Consequences:** Operators maintain `vmids.conf` alongside `hosts.yaml`; `deploy/install-remote.sh` accepts it as an optional third argument.

### [2026-12-02] Namespaced Proxmox Snapshot Lifecycle (`agent-` Prefix + Dual-Side Guardrails)

- **Context:** Agents performing risky VM/LXC maintenance need pre-change snapshots and rollback capability without risking deletion or overwrite of operator-managed or backup snapshots.
- **Decision:** Expose read-only `pve_snapshot_list` across all tiers and scoped `pve_snapshot_action` (`create`, `rollback`, `delete`) reusing the two-sided `allowed_vmids` + `vmids.conf` allowlist. Enforce Proxmox `CONFIGID_RE` (`^[a-zA-Z][a-zA-Z0-9_-]{1,39}$`) and require the `agent-` prefix on `create` and `delete` in both `policy.py` and `remote/infra-agent-ctl`. Allow `rollback` on any valid snapshot name with `confirm=True` on all tiers; require `confirm=True` on `delete` across all tiers and on `create` for `critical` hosts (`operational` allows direct `create`). Refuse all snapshot mutations on `sensitive` hosts and when remote `mode` is `readonly`.
- **Alternatives Considered:** Allowing arbitrary snapshot names for `create`/`delete` (rejected: could delete or collide with human/scheduled backups) or restricting `rollback` to `agent-` snapshots only (rejected: operators may ask agents to roll back to a known-good manual baseline).
- **Consequences:** Both layers must keep `validate_snapshot_name` and `agent-` prefix enforcement synchronized; `detect_pve_guest` in `remote/infra-agent-ctl` centralizes `qm`/`pct` resolution across Proxmox subcommands.

### [2026-12-02] Stdin-Piped Proxmox VM Notes Sync with Fail-Closed Secret Rejection

- **Context:** Agents need to store and retrieve compact operational runbooks in Proxmox VM/LXC notes (`description`), which Proxmox renders as Markdown in the web UI and stores percent-encoded inside guest configs.
- **Decision:** Add read-only `pve_notes_get` (extracting only the `description:` line from `qm/pct config`, URL-decoding in Python via `urllib.parse.unquote`, then redacting and truncating) and `pve_notes_set` (piping UTF-8 Markdown over SSH `stdin` while keeping `$SSH_ORIGINAL_COMMAND` tokenized as `pve-notes-set <vmid>`, passing `--description=<value>` to prevent `Getopt::Long` flag confusion on leading `-`). Cap payloads at `16384` bytes on both sides, reject NUL bytes, require `allowed_vmids` + `vmids.conf`, refuse `sensitive`/`readonly`, require `confirm=True` on `critical`, and fail closed in `policy.py` if `redact_secrets(notes) != notes`.
- **Alternatives Considered:** Passing base64-encoded notes inside `$SSH_ORIGINAL_COMMAND` (rejected: bloats syslog audit entries and mixes untrusted payload into command tokenization) or redacting-and-writing on `pve_notes_set` (rejected: fail-closed forces the caller to scrub before publishing to Proxmox).
- **Consequences:** `_run_remote` supports optional `stdin_data` while defaulting to `DEVNULL` for all other tools; `redact_secrets` preserves original line endings (`splitlines(keepends=True)`) so clean Markdown compares equal under `redact_secrets(notes) == notes`.

### [2026-12-02] Named Stack Roots and Transactional `stack_bootstrap`

- **Context:** Agents deploying new projects to target VMs need to create and register new Docker Compose stacks without receiving arbitrary filesystem write access or bypassing `stacks.conf`.
- **Decision:** Introduce dual-side named stack parent roots (`allowed_stack_roots` in `hosts.yaml` + `/etc/infra-agent-ctl/roots.conf`) and Git repository URL prefix allowlists (`allowed_repo_prefixes` + `/etc/infra-agent-ctl/repos.conf`) alongside an optional `0600` `/etc/infra-agent-ctl/git_deploy_key` provisioned via `deploy/install-remote.sh` (`--roots`, `--repos`, `--deploy-key`). `stack_bootstrap` supports `source="git"` (clones via `GIT_SSH_COMMAND` `BatchMode=yes`) and `source="compose"` (pipes `compose_yaml` over SSH `stdin` up to `65536` UTF-8 bytes, failing closed if `redact_secrets(compose_yaml) != compose_yaml`). Both validate with `docker compose config --quiet`, append `<stack>=<root_dir>/<stack>` to `stacks.conf`, and roll back the directory and `stacks.conf` entry on any failure via an `EXIT` trap.
- **Alternatives Considered:** Allowing raw filesystem paths in `stack_bootstrap` (rejected: enables path traversal and arbitrary directory writes) or registering stacks without Compose validation (rejected: leaves broken entries in `stacks.conf`).
- **Consequences:** Both layers enforce `65536`-byte caps (`_COMPOSE_YAML_MAX_BYTES` / `COMPOSE_YAML_MAX_BYTES`), `sensitive` hosts reject `allowed_stack_roots` and `allowed_repo_prefixes` at load, and `deploy/install-remote.sh` provisions `git_deploy_key` with `install -m 0600 -o root -g root` so secrets are never briefly world-readable.

### [2026-12-03] Zero-Key-on-VM Git Bundle Deployment and GHCR Workflow Standardization

- **Context:** Private repositories accessed over HTTPS or SSH fail on target VMs without stored credentials (`ls-remote-err` / `could not read Username`), and GitHub forbids reusing a single Deploy Key across multiple repositories while `infra-agent-ctl` only supports a single `/etc/infra-agent-ctl/git_deploy_key`.
- **Decision:** Standardize two primary deployment workflows while retaining `git_deploy_key` compatibility: (1) **Zero-key-on-VM local bundle sync** (`stack_bootstrap(source="bundle")` and `stack_sync`), where the local MCP server clones/bundles `refs/heads/<branch>` using the workstation's Git/SSH credentials (capped at `52428800` bytes / 50 MiB on both sides) and pipes the bundle over SSH `stdin` through `ForceCommand` to `git bundle verify` + `git clone` or `git fetch` + `git merge --ff-only FETCH_HEAD`; add optional `HostConfig.stack_repos` (`stack -> repo_url`, rejected on `sensitive` hosts) so `stack_sync` can omit `repo_url` and `stack_updates` can locally resolve `no-auth(<short_sha>)` rows via `git ls-remote`; (2) **GHCR/registry prebuilt workflow** (`stack_bootstrap(source="compose")` + `stack_updates(check_registry=True)` + `stack_apply(action="pull-up")`). Harden `stack-updates`, `stack-apply deploy`, and `stack-bootstrap git` with `GIT_TERMINAL_PROMPT=0` and `ahead`/`diverged` vs `behind` detection.
- **Alternatives Considered:** Provisioning per-stack deploy keys in `/etc/infra-agent-ctl/` or forwarding SSH agent sockets (`ForwardAgent=yes`) to target VMs (rejected: key sprawl and agent-forwarding exposes all workstation SSH keys to compromised VMs).
- **Consequences:** `ClearAllForwardings=yes` remains intact on all SSH calls, no GitHub credentials are needed on target VMs for bundle-deployed stacks, and `_GIT_BUNDLE_MAX_BYTES` (`52428800`) must stay synchronized between `policy.py` and `remote/infra-agent-ctl`.

### [2026-12-03] Global Operation Modes, Satellite Auto-Registration, and Blind-Pipe `.env` Provisioning

- **Context:** Agents needed global runtime safety controls (`observer` / `supervised` / `standard` / `autonomous`), frictionless post-bootstrap stack registration without mutating operator-owned `hosts.yaml`, and a way to provision stack `.env` secrets (e.g. from `request_secret(delivery="file")`) without leaking secret values into LLM context, `$SSH_ORIGINAL_COMMAND`, or `syslog`.
- **Decision:** (1) Introduce `INFRA_AGENT_MODE` (default `standard`) with strict fail-closed precedence that never relaxes `sensitive` hosts or remote `/etc/infra-agent-ctl/mode=readonly`; (2) Perform an additive-only merge of `allowed_stacks` and `stack_repos` from gitignored `hosts.generated.yaml` alongside `INFRA_AGENT_HOSTS` (forbidding protected fields and any `sensitive` host additions), populated automatically after `stack_bootstrap` succeeds; (3) Add `stack_env_set` / `stack-env-set <stack>`, which validates `KEY=VALUE` syntax, rejects NUL bytes, caps payloads at `65536` bytes on both sides, pipes `.env` exclusively over SSH `stdin`, atomically writes `<stack_dir>/.env` (`0600`), and returns only `KEY=[SET]` key names.
- **Alternatives Considered:** Passing `.env` contents as MCP string arguments or base64 in `$SSH_ORIGINAL_COMMAND` (rejected: exposes secret values in LLM tool-call history and remote `syslog`), or writing directly to `hosts.yaml` on `stack_bootstrap` (rejected: risks corrupting operator comments and tier config).
- **Consequences:** `_ENV_FILE_MAX_BYTES` (`65536`) must stay synchronized between `policy.py` and `remote/infra-agent-ctl`, `hosts.generated.yaml` remains gitignored, and `stack_env_set` never echoes secret values back to the MCP client.

### [2026-12-19] In-Memory OpenBao AppRole Integration Without Plaintext Read Tools

- **Context:** Production secrets (`secret/infra/github/ro`, `secret/infra/proxmox/opentofu`, `secret/apps/prod/*`) now live in OpenBao `2.7.2` with short-TTL AppRoles (`infra-agent-mcp`, `opentofu-iac`). Agents and OpenTofu need these credentials without storing plaintext `.env`/`.tfvars` files or leaking secret values into LLM context, shell history, or `audit.jsonl`.
- **Decision:** Add a zero-new-dependency stdlib client (`src/infra_agent_mcp/openbao.py`) using `BAO_ADDR`, `BAO_ROLE_ID`, `BAO_SECRET_ID` (plus optional `BAO_CACERT`/`BAO_NAMESPACE`), strictly enforcing `https://`, rejecting HTTP redirects, caching tokens in memory with TTL-aware `renew-self`/re-login, and retrying once on `403`. Integrate only as blind server-side consumers: (1) `secret/infra/github/ro` prioritizes `ghcr.io` in `resolve_workstation_registry_auth()` and injects `http.https://github.com/.extraheader` via `GIT_CONFIG_*` env vars in `run_local_git()` only for `https://github.com/` URLs; (2) `stack_env_set` / `stack_deploy_app` accept mutually exclusive `env_file` or `bao_path` (`secret/...`) and blind-pipe rendered `KEY=VALUE` lines over SSH `stdin`, returning only `KEY=[SET]`; (3) `iac/proxmox/scripts/tofu-with-bao.sh` injects `PROXMOX_VE_ENDPOINT`/`PROXMOX_VE_API_TOKEN` only into child `tofu` (stripping AppRole env vars) and revokes its token on exit. Never expose a generic OpenBao read MCP tool.
- **Alternatives Considered:** Adding `hvac`/`httpx` dependencies (rejected: unnecessary footprint for three REST calls), or adding a generic `openbao_read(path)` MCP tool (rejected: breaks LLM secret-isolation invariant).
- **Consequences:** All secret values stay out of tool outputs, `SSH_ORIGINAL_COMMAND`, `audit.jsonl`, and disk caches; `redaction.py` also masks `hvs.`/`hvb.`/`hvr.` tokens. Follow-on SSH CA and push credential-helper phases are documented in [`docs/openbao-next-phases.md`](../openbao-next-phases.md).

### [2026-12-20] Detached Async Build Jobs and Build/Recreate Separation

- **Context:** Long VM-side Docker builds (e.g. Chromium `apt-get install`) exceed the 180s MCP/SSH timeout, forcing agents into manual `host_exec` `ps`/`grep` polling loops, and killing `docker compose up -d --build` / `up -d` mid-recreation can leave orphan `<id>_<container>` instances stuck in `Created`.
- **Decision:** (1) Separate `docker compose build` from `docker compose up -d --no-build` in `stack-apply` (`up-build`, `deploy`) and `stack-sync` (`build`) so build failures or timeouts never leave containers half-recreated; (2) Add `async_job: bool = False` to `stack_apply` (`build`/`up-build`/`deploy`) and `stack_sync` (`build=True`) plus read-only `stack_job_status(host, job_id, lines=80)`. Git/bundle/compose-config validation remains synchronous before spawning a detached `setsid nohup` worker writing separate immutable `.meta`, parent-written `.pid`, and child-written `.done` files under `/var/lib/infra-agent-ctl/jobs` (`0700`, `MAX_STORED_JOBS=50`, per-stack `flock` active-job guard). Emit a multi-service `services=[...]` hint in `stack-plan` when >1 service exists.
- **Alternatives Considered:** Raising the SSH timeout beyond 180s (rejected: MCP clients enforce ~3m call deadlines) or adding `systemd-run` as a hard requirement (rejected: not guaranteed in minimal containers/mock test harnesses; `setsid nohup` works universally across Linux hosts).
- **Consequences:** `_JOB_ID_RE` / `validate_job_id` (`^[a-zA-Z0-9][a-zA-Z0-9_-]{7,63}$`) and `MAX_STORED_JOBS` (`50`) must stay synchronized between `policy.py` and `remote/infra-agent-ctl`. `stack-job-status` reconciles stale dead PIDs to `failed` only when writable.

### [2026-12-20] Ephemeral OpenBao SSH CA Certificates for `ai-agent`

- **Context:** Provisioning new VMs previously required generating or distributing static `ai-agent` SSH keys for `infra-agent-mcp`, creating standing credentials across the fleet.
- **Decision:** Implement opt-in Phase 2 SSH CA signing: (1) extend `openbao.py` with `sign_ssh_public_key_sync()` / `sign_ssh_public_key()` (`POST /v1/<mount>/sign/<role>`, mount/role/TTL/pubkey validation, single `403` retry); (2) extend `ssh.py` so setting `INFRA_AGENT_SSH_CA_ROLE` generates an ephemeral ED25519 keypair in `/dev/shm` (`0700`/`0600`), signs only the `.pub`, caches until 80% TTL, passes `-i`, `CertificateFile`, and `IdentitiesOnly=yes`, and wipes key/cert on rotation and exit; (3) add `--ca-pubkey` to `deploy/install-remote.sh` and optional `mcp_ssh_ca_public_key` to `iac/proxmox/` cloud-init, configuring `TrustedUserCAKeys`, `AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u`, and `/etc/ssh/auth_principals/ai-agent` (validated with `sshd -t` before reload) while keeping `ops` break-glass outside the CA.
- **Alternatives Considered:** Storing per-VM static `ops` or `ai-agent` private keys in OpenBao KV v2 (rejected: standing root/admin keys, break-glass dependency on OpenBao uptime, and `tfstate` leak risk if created inside OpenTofu).
- **Consequences:** Leaving `INFRA_AGENT_SSH_CA_ROLE` unset preserves full backwards compatibility with static `authorized_keys`. Once OpenBao's `ssh-client-signer/` engine and role are configured with admin privileges (`allowed_extensions=""`, `force-command="sudo -n /usr/local/bin/infra-agent-ctl"`), new VMs trust the CA solely for `ai-agent` with `<= 15m` cert lifetimes.

### [2026-12-21] Flat Proxmox Guest Tag Standard and OpenTofu Drift Guard

- **Context:** Proxmox VMs and LXCs lacked a formal tagging taxonomy and a scoped MCP tool (`pve_tags_get`/`pve_tags_set`), forcing ad-hoc `host_exec` calls and risking accidental tag overwrites or silent drift on OpenTofu-managed guests (`tofu` tag).
- **Decision:** Adopt flat lowercase tags (`^[a-z0-9][a-z0-9._-]{0,39}$`, max `12` tags/guest, `;`-separated, sorted/deduplicated) organized across 4 axes (`tier`, `management`, `runtime`, `workload`, plus optional flags). Expose `pve_tags_get` and `pve_tags_set` (`mode="merge"|"replace"|"remove"`, default `"merge"`), surface a fast `GUEST TAGS` summary in `pve-status` (reading `/etc/pve/{qemu-server,lxc}/*.conf` without extra Perl invocations), and document the concise standard in MCP `INSTRUCTIONS` and `vm-onboarding`/`vm-provision` skills. Keep `tags` outside `lifecycle.ignore_changes` in `iac/proxmox/` (so `terraform.tfvars` stays authoritative) and require `confirm=True` in `policy.py` whenever mutating a guest carrying `tofu`, removing `tofu`, or using `mode="replace"`.
- **Alternatives Considered:** Prefixed tags (`tier-critical`, `role-apps`) were rejected to stay concise and consistent with existing `tofu` guests (`hermes-hub`, `debian-13-cloud-tmpl`). Adding `tags` to `ignore_changes` in OpenTofu was rejected because tags are low-churn structural metadata that belong in Git for IaC guests (unlike `description`, which changes frequently via `pve_notes_set`).
- **Consequences:** `policy.py` and `remote/infra-agent-ctl` must keep `_PVE_TAG_RE` and `PVE_TAGS_MAX_COUNT` (`12`) synchronized; `pve_tags_set` performs a pre-mutation `pve-tags-get` check when `not confirm` in `supervised` mode to detect `tofu`-tagged guests before calling `pve-tags-set`.
