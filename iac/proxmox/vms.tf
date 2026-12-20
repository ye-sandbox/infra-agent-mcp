locals {
  cloud_init_file_name = {
    for k, v in var.vms : k => "cloud-init-${v.hostname}-${v.vmid}.yaml"
  }
}

resource "proxmox_virtual_environment_file" "cloud_init" {
  for_each = var.manage_cloud_init_snippets ? var.vms : {}

  content_type = "snippets"
  datastore_id = var.snippets_datastore_id
  node_name    = var.proxmox_node

  source_raw {
    file_name = local.cloud_init_file_name[each.key]
    data = templatefile("${path.module}/cloud-init/docker-host.yaml.tftpl", {
      hostname              = each.value.hostname
      admin_user            = var.admin_user
      admin_ssh_public_keys = var.admin_ssh_public_keys
      mcp_ssh_ca_public_key = var.mcp_ssh_ca_public_key != null ? trimspace(var.mcp_ssh_ca_public_key) : ""
      stack_root_path       = var.stack_root_path
      profile               = each.value.profile
      ufw_enabled           = each.value.ufw_enabled
      allowed_tcp_ports     = each.value.allowed_tcp_ports
      swap_mb               = each.value.swap_mb
      extra_packages        = each.value.extra_packages
    })
  }
}

resource "proxmox_virtual_environment_vm" "docker_host" {
  for_each = var.vms

  name        = each.value.hostname
  vm_id       = each.value.vmid
  node_name   = var.proxmox_node
  on_boot     = each.value.on_boot
  started     = each.value.started
  description = each.value.description
  tags        = distinct(concat(["tofu", "profile-${each.value.profile}"], each.value.tags))

  clone {
    vm_id = (
      each.value.clone_vmid != null
      ? each.value.clone_vmid
      : proxmox_virtual_environment_vm.template[each.value.template_key].vm_id
    )
    full = true
  }

  agent {
    enabled = true
  }

  cpu {
    cores = each.value.cores
    type  = "x86-64-v2-AES"
  }

  memory {
    dedicated = each.value.memory_mb
  }

  scsi_hardware = "virtio-scsi-single"

  disk {
    datastore_id = var.datastore_id
    interface    = "scsi0"
    size         = each.value.disk_gb
    discard      = "on"
    ssd          = true
  }

  network_device {
    bridge  = var.network_bridge
    vlan_id = each.value.vlan_id
  }

  initialization {
    datastore_id = var.datastore_id
    user_data_file_id = (
      var.manage_cloud_init_snippets
      ? proxmox_virtual_environment_file.cloud_init[each.key].id
      : "${var.snippets_datastore_id}:snippets/${local.cloud_init_file_name[each.key]}"
    )

    ip_config {
      ipv4 {
        address = each.value.ip_cidr
        gateway = each.value.ip_cidr == "dhcp" ? null : each.value.gateway
      }
    }

    dns {
      servers = each.value.nameservers
    }
  }

  # INVARIANT: prevent accidental VM destruction via `tofu destroy` or config edits;
  # ignore_changes on description preserves operational cards synced via `pve_notes_set`;
  # ignore_changes on clone allows retiring old base templates after full-clone creation.
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [description, clone]
  }
}

output "provisioned_vms" {
  description = "Summary of provisioned Docker host VMs and next onboarding steps."
  value = {
    for k, vm in proxmox_virtual_environment_vm.docker_host : k => {
      vmid       = vm.vm_id
      name       = vm.name
      node       = vm.node_name
      ipv4       = vm.ipv4_addresses
      stack_root = var.stack_root_path
    }
  }
}
