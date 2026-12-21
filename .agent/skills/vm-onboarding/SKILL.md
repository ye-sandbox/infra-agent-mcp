---
name: vm-onboarding
description: Strictly read-only SSH triage of a new VM or LXC container to generate a scrubbed local profile (profiles/<vm>.md), sync it to Proxmox VM notes via pve_notes_set, and optionally bootstrap infra-agent-ctl with hosts.yaml and stacks.conf snippets.
---

# Skill: VM Onboarding (`vm-onboarding`)

Use this playbook when onboarding a brand-new or undocumented Proxmox VM/LXC into local operational profiles and `infra-agent-mcp`.

## Hard Guardrails

- `[P0]` **Strictly read-only during triage:** Never install packages, edit configs, restart services, or mutate files on the guest during discovery.
- `[P0]` **Zero secret collection or publication:** Never read or copy `.env` files, private keys (`~/.ssh`, `/etc/ssl/private`), `/etc/shadow`, database passwords, API tokens, or credentials. Scrub all output before writing `profiles/<vm>.md` or calling `pve_notes_set`.
- `[P1]` **Redaction compatibility:** `pve_notes_set` fails closed if `redact_secrets(notes) != notes` and enforces a `16384`-byte UTF-8 cap. Avoid field labels matching secret patterns (e.g., `password:`, `token:`, `secret:`, `auth:`, `api_key:`) with non-`[REDACTED]` values.

## Step 1: Identify Target & Check Existing Proxmox State

1. Confirm target `<ssh-alias>`, Proxmox MCP host `<pve-host>`, and `<vmid>`.
2. Run read-only MCP checks on `<pve-host>` first:
   - `list_hosts()` to verify `<pve-host>` tier and whether `<vmid>` is in `allowed_vmids`.
   - `pve_status(host=<pve-host>)` to confirm guest type (`qemu` vs `lxc`), status, tags, and storage backend.
   - `pve_tags_get(host=<pve-host>, vmid=<vmid>)` to inspect existing flat Proxmox tags.
   - `pve_notes_get(host=<pve-host>, vmid=<vmid>)` to inspect any existing operator notes before overwriting.
   - `pve_snapshot_list(host=<pve-host>, vmid=<vmid>)` to note existing human/backup snapshots and confirm snapshot support.

## Step 2: Strictly Read-Only SSH Triage

Run a single bounded, read-only SSH inspection over `ssh -T -o BatchMode=yes <ssh-alias>` (no interactive shell, no secret files):

```bash
hostnamectl --static 2>/dev/null || hostname
cat /etc/os-release | grep -E '^(NAME|VERSION|PRETTY_NAME)='
uname -r
command -v apt-get dnf apk 2>/dev/null || true
df -h -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null || df -h /
systemctl --failed --no-pager --plain 2>/dev/null || true
systemctl list-units --type=service --state=running --no-pager --plain --no-legend 2>/dev/null | head -n 40
ss -tulpn 2>/dev/null | head -n 40
ufw status 2>/dev/null || true
if command -v docker >/dev/null 2>&1; then
    docker ps --format '{{.Names}}\t{{.Status}}\t{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.compose.project.working_dir"}}'
fi
```

If any command requires `sudo` (e.g., `ufw status` or `docker ps`), use read-only subcommands only or skip and mark `<unverified>` in the profile.

## Step 3: Author Scrubbed Local Profile (`profiles/<vm>.md`)

1. Copy the structure of [`profiles/TEMPLATE.md`](../../profiles/TEMPLATE.md) into `profiles/<vm>.md` (gitignored by `profiles/*.md`).
2. Keep the card compact and token-efficient (target <= 4 KB; hard ceiling `16384` UTF-8 bytes):
   - Populate Identity, OS & Packages, Services & Docker Stacks, Listening Ports & Firewall, Read-Only Smoke Tests, Snapshot Caveats, Do-Not-Touch Rules, and MCP Bootstrap Status.
   - Preserve any meaningful human notes discovered from `pve_notes_get` in Step 1.
   - Omit raw command dumps, container env vars, IPv6 noise, and any sensitive values.

## Step 4: Sync Profile to Proxmox VM Notes

1. If `<pve-host>` is `sensitive` or `<vmid>` is not in `allowed_vmids` / remote `/etc/infra-agent-ctl/vmids.conf`:
   - Keep `profiles/<vm>.md` locally and tell the operator which `allowed_vmids` / `vmids.conf` update is needed to enable `pve_notes_set`.
2. Otherwise:
   - On `operational` PVE hosts: call `pve_notes_set(host=<pve-host>, vmid=<vmid>, notes=<profile>)`.
   - On `critical` PVE hosts: present a brief diff/summary against prior `pve_notes_get` output and obtain explicit confirmation before calling `pve_notes_set(..., confirm=True)`.
3. Verify round-trip readability with `pve_notes_get(host=<pve-host>, vmid=<vmid>)`.
4. Ensure Proxmox tags follow the flat lowercase standard (`tier`, `management`, `runtime`, `workload`; optional flags only when notable; max 12 tags / 40 chars each):
   - Use `pve_tags_set(host=<pve-host>, vmid=<vmid>, tags=[...], mode="merge")` to avoid dropping existing tags.
   - Do not put IPs, ports, stacks, versions, dates, or secrets in tags — those belong in `pve_notes_set`.
   - Guests tagged `tofu` are managed by `iac/proxmox/` (require `confirm=True` and prefer updating `terraform.tfvars` instead of drifting live).

## Step 5: Optional `infra-agent-ctl` Bootstrap (Token Savings)

Ask the operator whether to onboard the guest itself onto `infra-agent-mcp` so routine future checks use low-token MCP tools (`host_vitals`, `service_triage`, `stack_plan`, `service_logs`) instead of raw SSH.

If approved:

1. Generate candidate config snippets for the operator to review:
   - **`stacks.conf`** (for `/etc/infra-agent-ctl/stacks.conf`, if Docker Compose stacks were found):
     ```ini
     <stack-name>=/absolute/path/to/stack
     ```
   - **`hosts.yaml`** entry (default to `critical` or `sensitive` unless the operator specifies `operational`):
     ```yaml
       <vm-name>:
         ssh_host: <ssh-alias-for-ai-agent>
         tier: critical
         role: <role>
         tags: [<tags>]
         allowed_stacks: [<stacks>]
         allowed_units: [<units>]
         restart_units: []
     ```
2. Install the remote dispatcher and locked-down `ai-agent` user via:
   ```bash
   deploy/install-remote.sh <admin@vm> [stacks.conf] --setup-user <path-to-mcp-agent.pub> [--readonly]
   ```
3. Verify MCP connectivity (`list_hosts`, `host_vitals`, `service_triage`) and update the **MCP Bootstrap Status** section in both `profiles/<vm>.md` and `pve_notes_set`.
