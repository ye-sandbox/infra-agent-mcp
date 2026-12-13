# Proxmox VE Provisioning (`iac/proxmox`)

OpenTofu (`>= 1.7`) configuration using [`bpg/proxmox`](https://registry.terraform.io/providers/bpg/proxmox/latest/docs) to manage Proxmox cloud-init base templates and Docker host VMs ready for onboarding into `infra-agent-mcp`.

## Safety & Conventions

- **Zero hardcoded secrets:** Authenticate with environment variables (`PROXMOX_VE_ENDPOINT` and `PROXMOX_VE_API_TOKEN`) rather than storing tokens in `.tf` or `.tfvars` files.
- **Reserved VMID ranges (enforced by `validation` blocks):**
  - `9000+`: Base VM templates (`templates.tf`).
  - `300..8999`: Managed VMs (`vms.tf`), leaving `100..299` untouched for existing/manual guests.
- **Destruction guard:** Every VM in `vms.tf` sets `lifecycle { prevent_destroy = true }` and ignores drift on `description` so operational cards written by `pve_notes_set` are preserved.
- **Native state encryption (optional):** OpenTofu `>= 1.7` supports client-side AES-GCM state & plan encryption. Uncomment the `encryption` block in [`versions.tf`](versions.tf) and `state_passphrase` in [`variables.tf`](variables.tf), then export `TF_VAR_state_passphrase`.
- **Approval gate:** Always run `tofu plan` and review the diff with a human operator before running `tofu apply`.

## Prerequisites

1. OpenTofu `>= 1.7.0`.
2. Proxmox VE API token with permissions to manage VMs, disks, and datastore files/snippets, plus SSH access for snippet uploads (`proxmox_ssh_user`, default `root` with SSH agent).
3. Ensure the `snippets` content type is enabled on `snippets_datastore_id` (default `local`) in Proxmox (`Datacenter -> Storage -> local -> Edit -> Content`).
4. Inspect existing templates and ISO/image storages first via the `pve_template_list` MCP tool so VMIDs and storage names do not collide.

## Workflow

```bash
cd iac/proxmox
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars (gitignored) with your node, storages, SSH pubkey, and VM definitions

export PROXMOX_VE_ENDPOINT="https://pve.example.internal:8006/"
export PROXMOX_VE_API_TOKEN="tofu@pam!iac=replace-with-token-secret"

tofu init
tofu plan -out=main.tfplan
# Review main.tfplan carefully; obtain human approval before applying:
tofu apply main.tfplan
```

## Post-Provision Onboarding (`infra-agent-mcp`)

Cloud-init applies the selected `profile` (`docker` installs Docker + Compose v2 and creates `${stack_root_path}`; `db` and `base` skip Docker), starts `qemu-guest-agent`, optionally configures swap (`swap_mb`) and `ufw` (`ufw_enabled`, `22/tcp` + `allowed_tcp_ports`), and prepares the `ai-agent` user directory. Complete onboarding from the repository root:

```bash
# Install remote/infra-agent-ctl, sudoers, and ForceCommand authorized_keys on the new VM:
deploy/install-remote.sh ops@<vm-ip> --roots roots.conf --setup-user ~/path/to/mcp-agent.pub
```

Then add the host to `hosts.yaml` (and its VMID to the Proxmox node's `allowed_vmids` + `/etc/infra-agent-ctl/vmids.conf` if needed) and follow the [`vm-provision`](../../.agent/skills/vm-provision/SKILL.md) / [`vm-onboarding`](../../.agent/skills/vm-onboarding/SKILL.md) workflows to generate `profiles/<vm>.md` and sync Proxmox notes via `pve_notes_set`.
