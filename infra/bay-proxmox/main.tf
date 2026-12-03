terraform {
  required_version = ">= 1.7"

  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = "0.111.1"
    }
  }
}

# pvecli iac injects these through the environment. Direct Terraform callers
# can also use the provider's PROXMOX_VE_ENDPOINT and PROXMOX_VE_API_TOKEN.
provider "proxmox" {
  endpoint  = var.proxmox_endpoint
  api_token = var.proxmox_api_token
}

variable "proxmox_endpoint" {
  type    = string
  default = null
}

variable "proxmox_api_token" {
  type      = string
  default   = null
  sensitive = true
}

variable "node_name" {
  type        = string
  description = "Proxmox node that will run the builder."
}

variable "template_vm_id" {
  type        = number
  description = "Ubuntu cloud-init template with the QEMU guest agent, Docker and Buildx installed."
}

variable "vm_id" {
  type        = number
  description = "Reserved VMID for this shared builder."
  default     = 600
  validation {
    condition     = var.vm_id >= 100 && var.vm_id <= 999999999 && floor(var.vm_id) == var.vm_id
    error_message = "Use an integer Proxmox VMID between 100 and 999999999."
  }
}

variable "ssh_public_key" {
  type        = string
  description = "One Ed25519 public key for the bayops cloud-init account."
  validation {
    condition     = can(regex("^ssh-ed25519 [A-Za-z0-9+/=]+([ \t][^\r\n]*)?$", trimspace(var.ssh_public_key)))
    error_message = "Provide one plain Ed25519 SSH public key."
  }
}

variable "bridge" {
  type    = string
  default = "vmbr0"
}

variable "datastore_id" {
  type    = string
  default = "local-lvm"
}

variable "disk_gib" {
  type    = number
  default = 32
}

resource "proxmox_virtual_environment_vm" "builder" {
  name        = "shuttle-bay-builder"
  description = "Shuttle Bay dedicated image builder and external HTTPS probe"
  node_name   = var.node_name
  vm_id       = var.vm_id
  tags        = ["shuttle-bay", "builder", "probe"]
  on_boot     = true
  started     = true

  clone {
    vm_id = var.template_vm_id
    full  = true
  }

  cpu {
    cores   = 6
    sockets = 1
    type    = "host"
  }

  memory {
    dedicated = 12288
    floating  = 4096
  }

  agent {
    enabled = true
  }

  initialization {
    datastore_id = var.datastore_id

    ip_config {
      ipv4 {
        address = "dhcp"
      }
    }

    user_account {
      username = "bayops"
      keys     = [regex("^ssh-ed25519 [A-Za-z0-9+/=]+", trimspace(var.ssh_public_key))]
    }
  }

  network_device {
    bridge = var.bridge
  }

  disk {
    datastore_id = var.datastore_id
    interface    = "scsi0"
    size         = var.disk_gib
  }

  lifecycle {
    precondition {
      condition     = var.template_vm_id >= 100 && floor(var.template_vm_id) == var.template_vm_id && var.template_vm_id != var.vm_id
      error_message = "Select a valid template VMID distinct from the builder VMID."
    }
  }
}

output "vm_id" {
  value = proxmox_virtual_environment_vm.builder.vm_id
}
