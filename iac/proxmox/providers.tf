# Authentication is read from environment variables by bpg/proxmox:
#   export PROXMOX_VE_ENDPOINT="https://pve.example.internal:8006/"
#   export PROXMOX_VE_API_TOKEN="tofu@pam!iac=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
# Never hardcode API tokens, passwords, or private keys in .tf or .tfvars files.

provider "proxmox" {
  endpoint = var.proxmox_endpoint
  insecure = var.proxmox_insecure

  ssh {
    agent    = true
    username = var.proxmox_ssh_user
  }
}
