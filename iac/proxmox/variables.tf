variable "proxmox_endpoint" {
  description = "Proxmox VE API URL (or omit to use PROXMOX_VE_ENDPOINT env var)."
  type        = string
  default     = null
}

variable "proxmox_insecure" {
  description = "Skip TLS verification for self-signed Proxmox VE certificates."
  type        = bool
  default     = false
}

variable "proxmox_ssh_user" {
  description = "SSH user on the Proxmox host used by bpg/proxmox for snippet/file operations."
  type        = string
  default     = "root"
}

variable "proxmox_node" {
  description = "Target Proxmox VE node name."
  type        = string
  default     = "pve"
}

variable "datastore_id" {
  description = "Proxmox storage ID for VM root disks and cloud-init drives (e.g. local-lvm, local-zfs)."
  type        = string
  default     = "local-lvm"
}

variable "snippets_datastore_id" {
  description = "Proxmox directory storage ID with 'snippets' content enabled for cloud-init files."
  type        = string
  default     = "local"
}

variable "manage_cloud_init_snippets" {
  description = "Upload cloud-init snippets via bpg/proxmox SSH. Set false when snippets are pre-uploaded out-of-band (for example via infra-agent-mcp host_exec)."
  type        = bool
  default     = true
}

variable "image_datastore_id" {
  description = "Proxmox directory storage ID for downloaded cloud images (content_type = import or iso)."
  type        = string
  default     = "local"
}

variable "network_bridge" {
  description = "Default Proxmox Linux/OVS bridge for VM NICs."
  type        = string
  default     = "vmbr0"
}

variable "admin_user" {
  description = "Primary operator sudo user provisioned by cloud-init on new VMs."
  type        = string
  default     = "ops"
}

variable "admin_ssh_public_keys" {
  description = "SSH public keys authorized for admin_user on newly provisioned VMs."
  type        = list(string)
  default     = []
}

variable "mcp_ssh_ca_public_key" {
  description = "Optional OpenBao SSH user CA public key trusted solely for ai-agent (via AuthorizedPrincipalsFile). Keep ops outside the CA."
  type        = string
  default     = null

  validation {
    condition = (
      var.mcp_ssh_ca_public_key == null
      ? true
      : can(regex("^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)) [A-Za-z0-9+/=]+( [A-Za-z0-9@._:+-]+)*$", trimspace(var.mcp_ssh_ca_public_key)))
    )
    error_message = "mcp_ssh_ca_public_key must be null or a single-line OpenSSH public key."
  }
}

variable "stack_root_path" {
  description = "Base directory pre-created on new Docker hosts for infra-agent-mcp stack_bootstrap."
  type        = string
  default     = "/opt/stacks"
}

variable "templates" {
  description = "Cloud-init base VM templates to build on Proxmox (reserved VMID range: 9000+)."
  type = map(object({
    vmid         = number
    name         = string
    image_url    = string
    image_file   = string
    content_type = optional(string, "import")
    cores        = optional(number, 2)
    memory_mb    = optional(number, 2048)
    tags         = optional(list(string), [])
  }))
  default = {}

  validation {
    condition = alltrue([
      for t in values(var.templates) : t.vmid >= 9000 && t.vmid <= 999999999
    ])
    error_message = "Template VMIDs must be in the reserved 9000+ range."
  }
}

variable "vms" {
  description = "Docker host VMs cloned from templates (reserved VMID range: 300..8999)."
  type = map(object({
    vmid              = number
    hostname          = string
    template_key      = optional(string)
    clone_vmid        = optional(number)
    cores             = optional(number, 2)
    memory_mb         = optional(number, 4096)
    disk_gb           = optional(number, 40)
    ip_cidr           = optional(string, "dhcp")
    gateway           = optional(string)
    nameservers       = optional(list(string), ["1.1.1.1", "9.9.9.9"])
    vlan_id           = optional(number)
    tags              = optional(list(string), ["docker"])
    profile           = optional(string, "docker")
    ufw_enabled       = optional(bool, true)
    allowed_tcp_ports = optional(list(number), [])
    swap_mb           = optional(number, 0)
    extra_packages    = optional(list(string), [])
    on_boot           = optional(bool, true)
    started           = optional(bool, true)
    description       = optional(string, "Managed by OpenTofu (iac/proxmox)")
  }))
  default = {}

  validation {
    condition = alltrue([
      for v in values(var.vms) : v.vmid >= 300 && v.vmid < 9000
    ])
    error_message = "VM VMIDs must be in the reserved 300..8999 range (templates use 9000+)."
  }

  validation {
    condition = alltrue([
      for v in values(var.vms) : (v.template_key != null) != (v.clone_vmid != null)
    ])
    error_message = "Each VM must specify exactly one of template_key or clone_vmid."
  }

  validation {
    condition = alltrue([
      for v in values(var.vms) : contains(["docker", "db", "base"], v.profile)
    ])
    error_message = "VM profile must be one of: docker, db, base."
  }

  validation {
    condition = alltrue([
      for v in values(var.vms) : alltrue([
        for p in v.allowed_tcp_ports : p >= 1 && p <= 65535
      ])
    ])
    error_message = "allowed_tcp_ports entries must be valid TCP port numbers (1..65535)."
  }

  validation {
    condition = alltrue([
      for v in values(var.vms) : v.swap_mb >= 0
    ])
    error_message = "swap_mb must be >= 0."
  }
}

variable "lxc_templates" {
  description = "LXC rootfs templates (vztmpl) to download to Proxmox storage."
  type = map(object({
    url       = string
    file_name = string
    os_type   = optional(string, "debian")
  }))
  default = {}
}

variable "lxcs" {
  description = "Proxmox LXC containers (reserved VMID range: 300..8999)."
  type = map(object({
    vmid             = number
    hostname         = string
    lxc_template_key = optional(string)
    template_file_id = optional(string)
    os_type          = optional(string, "debian")
    unprivileged     = optional(bool, true)
    cores            = optional(number, 4)
    memory_mb        = optional(number, 6144)
    swap_mb          = optional(number, 2048)
    disk_gb          = optional(number, 32)
    ip_cidr          = optional(string, "dhcp")
    gateway          = optional(string)
    nameservers      = optional(list(string), ["1.1.1.1", "9.9.9.9"])
    vlan_id          = optional(number)
    tags             = optional(list(string), ["lxc"])
    profile          = optional(string, "ai")
    nesting          = optional(bool)
    device_passthrough = optional(list(object({
      path       = string
      uid        = optional(number, 0)
      gid        = optional(number, 0)
      mode       = optional(string, "0660")
      deny_write = optional(bool, false)
    })), [])
    on_boot     = optional(bool, true)
    started     = optional(bool, true)
    description = optional(string, "Managed by OpenTofu (iac/proxmox)")
  }))
  default = {}

  validation {
    condition = alltrue([
      for c in values(var.lxcs) : c.vmid >= 300 && c.vmid < 9000
    ])
    error_message = "LXC VMIDs must be in the reserved 300..8999 range."
  }

  validation {
    condition = alltrue([
      for c in values(var.lxcs) : (c.lxc_template_key != null) != (c.template_file_id != null)
    ])
    error_message = "Each LXC must specify exactly one of lxc_template_key or template_file_id."
  }

  validation {
    condition = alltrue([
      for c in values(var.lxcs) : contains(["ai", "docker", "base"], c.profile)
    ])
    error_message = "LXC profile must be one of: ai, docker, base."
  }

  validation {
    condition = alltrue([
      for c in values(var.lxcs) : c.swap_mb >= 0
    ])
    error_message = "LXC swap_mb must be >= 0."
  }
}

# Uncomment when enabling the native state encryption block in versions.tf:
# variable "state_passphrase" {
#   description = "Passphrase for OpenTofu native state encryption (set via TF_VAR_state_passphrase)."
#   type        = string
#   sensitive   = true
# }
