resource "proxmox_virtual_environment_download_file" "cloud_image" {
  for_each = var.templates

  content_type = each.value.content_type
  datastore_id = var.image_datastore_id
  node_name    = var.proxmox_node
  url          = each.value.image_url
  file_name    = each.value.image_file
  overwrite    = false
}

resource "proxmox_virtual_environment_download_file" "lxc_template" {
  for_each = var.lxc_templates

  content_type = "vztmpl"
  datastore_id = var.image_datastore_id
  node_name    = var.proxmox_node
  url          = each.value.url
  file_name    = each.value.file_name
  overwrite    = false
}

resource "proxmox_virtual_environment_vm" "template" {
  for_each = var.templates

  name        = each.value.name
  vm_id       = each.value.vmid
  node_name   = var.proxmox_node
  template    = true
  started     = false
  description = "Cloud-init base template managed by OpenTofu (iac/proxmox)."
  tags        = distinct(concat(["template", "tofu"], each.value.tags))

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
    import_from  = proxmox_virtual_environment_download_file.cloud_image[each.key].id
    interface    = "scsi0"
    discard      = "on"
    ssd          = true
  }

  initialization {
    datastore_id = var.datastore_id

    ip_config {
      ipv4 {
        address = "dhcp"
      }
    }
  }

  network_device {
    bridge = var.network_bridge
  }

  operating_system {
    type = "l26"
  }

  serial_device {}

  vga {
    type = "serial0"
  }
}
