terraform {
  required_version = ">= 1.7.0"

  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = "~> 0.69"
    }
  }

  # Optional OpenTofu >= 1.7 native client-side state & plan encryption.
  # Uncomment and set TF_VAR_state_passphrase (min 16 chars) in your environment
  # before running `tofu init` / `tofu plan` / `tofu apply`.
  #
  # encryption {
  #   key_provider "pbkdf2" "state_key" {
  #     passphrase = var.state_passphrase
  #   }
  #
  #   method "aes_gcm" "state_method" {
  #     keys = key_provider.pbkdf2.state_key
  #   }
  #
  #   state {
  #     method   = method.aes_gcm.state_method
  #     enforced = true
  #   }
  #
  #   plan {
  #     method   = method.aes_gcm.state_method
  #     enforced = true
  #   }
  # }
}
