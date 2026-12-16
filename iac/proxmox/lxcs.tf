resource "proxmox_virtual_environment_container" "lxc" {
  for_each = var.lxcs

  node_name     = var.proxmox_node
  vm_id         = each.value.vmid
  description   = each.value.description
  unprivileged  = each.value.unprivileged
  start_on_boot = each.value.on_boot
  started       = each.value.started
  tags          = distinct(concat(["tofu", "lxc", "profile-${each.value.profile}"], each.value.tags))

  features {
    nesting = each.value.nesting != null ? each.value.nesting : (each.value.profile == "docker")
  }

  cpu {
    cores = each.value.cores
  }

  memory {
    dedicated = each.value.memory_mb
    swap      = each.value.swap_mb
  }

  disk {
    datastore_id = var.datastore_id
    size         = each.value.disk_gb
  }

  network_interface {
    name    = "eth0"
    bridge  = var.network_bridge
    vlan_id = each.value.vlan_id
  }

  operating_system {
    template_file_id = (
      each.value.template_file_id != null
      ? each.value.template_file_id
      : proxmox_virtual_environment_download_file.lxc_template[each.value.lxc_template_key].id
    )
    type = (
      each.value.lxc_template_key != null
      ? var.lxc_templates[each.value.lxc_template_key].os_type
      : each.value.os_type
    )
  }

  initialization {
    hostname = each.value.hostname

    ip_config {
      ipv4 {
        address = each.value.ip_cidr
        gateway = each.value.ip_cidr == "dhcp" ? null : each.value.gateway
      }
    }

    dns {
      servers = each.value.nameservers
    }

    user_account {
      keys = var.admin_ssh_public_keys
    }
  }

  dynamic "device_passthrough" {
    for_each = each.value.device_passthrough
    content {
      path       = device_passthrough.value.path
      uid        = device_passthrough.value.uid
      gid        = device_passthrough.value.gid
      mode       = device_passthrough.value.mode
      deny_write = device_passthrough.value.deny_write
    }
  }

  # INVARIANT: prevent accidental LXC destruction via `tofu destroy` or config edits;
  # ignore_changes on description preserves operational cards synced via `pve_notes_set`.
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [description]
  }
}

output "provisioned_lxcs" {
  description = "Summary of provisioned LXC containers and next onboarding steps."
  value = {
    for k, lxc in proxmox_virtual_environment_container.lxc : k => {
      vmid       = lxc.vm_id
      node       = lxc.node_name
      ipv4       = lxc.ipv4
      profile    = var.lxcs[k].profile
      stack_root = var.stack_root_path
    }
  }
}
