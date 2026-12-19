# Proxmox VE Provisioning (`iac/proxmox`)

OpenTofu (`>= 1.7`) configuration using [`bpg/proxmox`](https://registry.terraform.io/providers/bpg/proxmox/latest/docs) to manage Proxmox cloud-init base templates, Docker host VMs, and LXC containers (including an `ai` profile for local Ollama inference) ready for onboarding into `infra-agent-mcp`.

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

### Recommended: OpenBao AppRole wrapper (`scripts/tofu-with-bao.sh`)

To avoid exporting `PROXMOX_VE_API_TOKEN` in shell history, `.env`, or `.tfvars`, use [`scripts/tofu-with-bao.sh`](scripts/tofu-with-bao.sh) with the `opentofu-iac` AppRole (`secret/infra/proxmox/opentofu`):

```bash
export BAO_ADDR="https://bao.homelab.yegear.dev"   # or https://10.10.10.1:8200 with BAO_CACERT
export BAO_ROLE_ID="<opentofu-iac-role-id>"
export BAO_SECRET_ID="<opentofu-iac-secret-id>"

./scripts/tofu-with-bao.sh init
./scripts/tofu-with-bao.sh plan -out=main.tfplan
# Review main.tfplan carefully; obtain human approval before applying:
./scripts/tofu-with-bao.sh apply main.tfplan
```

The wrapper injects `PROXMOX_VE_ENDPOINT` and `PROXMOX_VE_API_TOKEN` only into the child `tofu` process (stripping `BAO_ROLE_ID` and `BAO_SECRET_ID`), disables HTTP redirects, passes `X-Vault-Token` via `curl --config -`, and revokes the short-lived token on exit.

## Post-Provision Onboarding (`infra-agent-mcp`)

Cloud-init applies the selected `profile` (`docker` installs Docker + Compose v2 and creates `${stack_root_path}`; `db` and `base` skip Docker), starts `qemu-guest-agent`, optionally configures swap (`swap_mb`) and `ufw` (`ufw_enabled`, `22/tcp` + `allowed_tcp_ports`), and prepares the `ai-agent` user directory. Complete onboarding from the repository root:

```bash
# Install remote/infra-agent-ctl, sudoers, and ForceCommand authorized_keys on the new VM:
deploy/install-remote.sh ops@<vm-ip> --roots roots.conf --setup-user ~/path/to/mcp-agent.pub
```

Then add the host to `hosts.yaml` (and its VMID to the Proxmox node's `allowed_vmids` + `/etc/infra-agent-ctl/vmids.conf` if needed) and follow the [`vm-provision`](../../.agent/skills/vm-provision/SKILL.md) / [`vm-onboarding`](../../.agent/skills/vm-onboarding/SKILL.md) workflows to generate `profiles/<vm>.md` and sync Proxmox notes via `pve_notes_set`.

## LXC Containers (`lxcs.tf`)

LXC containers (`var.lxcs`) do not use cloud-init. After `tofu apply`, bootstrap the container OS (`ai`, `docker`, or `base` profile) with [`scripts/setup-lxc.sh`](scripts/setup-lxc.sh) before running `deploy/install-remote.sh`:

```bash
# Example: configure an AI/Ollama LXC and pull qwen3:4b (restricting port 11434 to your LAN/router CIDR)
ssh -T root@<lxc-ip> 'bash -s -- --profile ai --allow-from 192.0.2.0/24 --pull qwen3:4b' < iac/proxmox/scripts/setup-lxc.sh

# Then install infra-agent-ctl (use allowed_units: [ollama, ssh] in hosts.yaml for the ai profile):
deploy/install-remote.sh ops@<lxc-ip> --setup-user ~/path/to/mcp-agent.pub
```
