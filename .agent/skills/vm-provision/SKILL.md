---
name: vm-provision
description: Provision and size new Proxmox VMs via OpenTofu (iac/proxmox/) after MCP PVE preflight, then complete cloud-init wait, remote dispatcher bootstrap (install-remote.sh), and vm-onboarding.
---

# Skill: VM Provisioning (`vm-provision`)

Use this playbook when the user asks to create and configure a new Proxmox VM tailored to a workload (Docker app host, database host, or base Linux VM) using `iac/proxmox/` as the single source of truth.

## Hard Guardrails

- `[P0]` **Approval gate before `tofu apply`:** Always run `tofu plan -out=main.tfplan`, summarize the planned VMID, resources, storage, IP/VLAN, firewall ports, and `profile`, and wait for explicit human approval before running `tofu apply main.tfplan`.
- `[P0]` **Never destroy or touch out-of-range guests:** Provisioned VMs MUST use VMIDs `300..8999` (templates use `9000+`, leaving `100..299` untouched). Never run `tofu destroy` or remove `lifecycle { prevent_destroy = true }`.
- `[P0]` **Zero hardcoded secrets:** Never put `PROXMOX_VE_API_TOKEN`, passwords, or private keys in `.tf`, `.tfvars`, `hosts.example.yaml`, or `pve_notes_set` notes. Use environment variables (`PROXMOX_VE_ENDPOINT`, `PROXMOX_VE_API_TOKEN`) and `iac/proxmox/terraform.tfvars` (gitignored).
- `[P1]` **Verify OpenTofu availability first:** Confirm `tofu` is installed and `PROXMOX_VE_ENDPOINT` / `PROXMOX_VE_API_TOKEN` are set before planning. If absent, halt and inform the human.

## Step 1: PVE Preflight via MCP

1. Call `list_hosts()` to identify the target `<pve-host>` and verify its tier.
2. Call `pve_status(host=<pve-host>)` to inspect existing `qm`/`pct` VMIDs and available storage/memory headroom.
3. Call `pve_template_list(host=<pve-host>)` to confirm the base template VMID (`9000+` or existing template `clone_vmid`) and active storages (`datastore_id`, `snippets_datastore_id`, `image_datastore_id`).
4. Pick an unused `vmid` in `300..8999` and confirm the target IP/CIDR and gateway (or `dhcp`) do not collide with existing hosts.

## Step 2: Select Workload Profile & Sizing

Translate the user's request into a `vms` entry in `iac/proxmox/terraform.tfvars` (copy from `iac/proxmox/terraform.tfvars.example` if `terraform.tfvars` does not exist yet):

| Workload Intent | `profile` | Suggested `cores` / `memory_mb` / `disk_gb` | `swap_mb` | Typical `allowed_tcp_ports` |
|---|---|---|---|---|
| Lightweight web / single compose stack | `docker` | `2` / `4096` / `40` | `2048` | `[80, 443]` (or reverse-proxy only) |
| Multi-service / build-heavy Docker host | `docker` | `4` / `8192` / `80` | `2048` | `[80, 443]` |
| Dedicated database / stateful service | `db` | `2–4` / `4096–8192` / `60+` | `0–2048` | `[5432]` / `[3306]` (prefer private VLAN) |
| General Linux utility / bastion / runner | `base` | `2` / `2048–4096` / `30` | `1024` | `[]` (`22/tcp` always allowed when `ufw_enabled=true`) |
| Local AI inference LXC (4B models via Ollama) | `ai` (`lxcs`) | `4–6` / `6144` / `32` | `2048` | `[11434]` (restrict to internal LAN / `hydra-llm-router`) |

- Keep `ufw_enabled = true` unless the host sits behind a strict external firewall and the user explicitly asks to disable host-level `ufw`.
- Keep `tags` flat lowercase (`operational` / `critical` / `sensitive`, runtime like `docker` / `linux` / `db`, 1–2 workload names); `vms.tf`/`lxcs.tf` automatically add `tofu` and `profile-<profile>` (and `lxc` for containers). `tags` intentionally stays outside `ignore_changes` so `terraform.tfvars` remains the source of truth.
- Add `extra_packages` only when the workload explicitly needs host-level packages (e.g., `["postgresql-client", "jq"]`).
- Ensure `admin_ssh_public_keys` contains the operator's public key so post-provision SSH works immediately.

## Step 3: Plan & Apply with Human Approval

Run from `iac/proxmox/`:

```bash
tofu init -upgrade=false
tofu fmt -check
tofu validate
tofu plan -out=main.tfplan
```

1. Present the `tofu plan` summary (VMID, hostname, `profile`, `cores`, `memory_mb`, `disk_gb`, IP/VLAN, `allowed_tcp_ports`) to the human.
2. Only after explicit human confirmation, run:

```bash
tofu apply main.tfplan
rm -f main.tfplan
```

## Step 4: Wait for Cloud-Init & Bootstrap `infra-agent-ctl`

1. Obtain the new VM IP from `tofu output -json provisioned_vms` (or `ip_cidr`).
2. Wait for cloud-init to finish over SSH (`ssh -T -o BatchMode=yes <admin_user>@<vm-ip>`):

```bash
cloud-init status --wait
cat /etc/infra-agent-ctl/.cloud-init-ready
```

3. From the repository root, install the restricted dispatcher, `sudoers`, and `ForceCommand` key on the new VM:

```bash
deploy/install-remote.sh <admin_user>@<vm-ip> --roots roots.conf --setup-user ~/path/to/mcp-agent.pub
```

4. Register the new host in `hosts.yaml` (and add its `vmid` to `<pve-host>`'s `allowed_vmids` in `hosts.yaml` + `/etc/infra-agent-ctl/vmids.conf` on the Proxmox host if PVE snapshot/power control is desired).

## Step 5: Handoff to `vm-onboarding` and `project-deploy`

1. Run the [`vm-onboarding`](../vm-onboarding/SKILL.md) workflow to generate `profiles/<vm>.md` and sync scrubbed notes via `pve_notes_set`.
2. If the user also requested deploying an application onto the new VM, proceed with [`project-deploy`](../project-deploy/SKILL.md).
