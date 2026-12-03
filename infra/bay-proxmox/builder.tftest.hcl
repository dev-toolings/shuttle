mock_provider "proxmox" {}

variables {
  node_name      = "pve"
  template_vm_id = 9530
  ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO4vsE10sRvWt5EP1n0GZxssGdSgZnVB0iHMdMfl5aG1 example"
}

run "default_builder" {
  command = plan

  assert {
    condition     = output.vm_id == 600 && proxmox_virtual_environment_vm.builder.name == "shuttle-bay-builder"
    error_message = "The workstation controller and Terraform must agree on builder identity."
  }
  assert {
    condition     = proxmox_virtual_environment_vm.builder.cpu[0].cores == 6 && proxmox_virtual_environment_vm.builder.cpu[0].type == "host"
    error_message = "The builder must expose six host CPU cores."
  }
  assert {
    condition     = proxmox_virtual_environment_vm.builder.memory[0].dedicated == 12288
    error_message = "The builder must be configured for 12 GiB of RAM."
  }
  assert {
    condition     = one(one(proxmox_virtual_environment_vm.builder.initialization).user_account).keys[0] == "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO4vsE10sRvWt5EP1n0GZxssGdSgZnVB0iHMdMfl5aG1"
    error_message = "The SSH key comment must stay on the workstation."
  }
}

run "reject_template_collision" {
  command = plan
  variables {
    vm_id = 9530
  }
  expect_failures = [proxmox_virtual_environment_vm.builder]
}
