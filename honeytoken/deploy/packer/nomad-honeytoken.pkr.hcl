# Copyright IBM Corp. 2015, 2026
# SPDX-License-Identifier: BUSL-1.1

# Example only: merge these pieces into the existing Nomad server/client Packer
# template. Replace the step that installs stock Nomad (releases.hashicorp.com
# download or the hashicorp apt/yum repo) with the provisioners below.

variable "nomad_honeytoken_version" {
  type        = string
  description = "Release name from the honeytoken-release workflow, e.g. 2.1.2-dev-honeytoken.1"
}

variable "nomad_github_token" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Only while JulianUO/nomad is private: a token with read access to it. Leave empty once public."
}

# Inside the existing build { } block:
build {
  # sources = [...existing amazon-ebs source...]

  provisioner "file" {
    source      = "honeytoken/deploy/install-nomad.sh"
    destination = "/tmp/install-nomad.sh"
  }

  # Downloads the zip from the GitHub release and checks its SHA256SUMS. The
  # image needs curl and unzip. To avoid putting a token on the builder while
  # the repo is private, download on the Packer host instead
  # (gh release download honeytoken-2.1.2-1 -R JulianUO/nomad) and pass the zip
  # with a "file" provisioner plus NOMAD_HT_ZIP / NOMAD_HT_SHA256.
  provisioner "shell" {
    environment_vars = [
      "NOMAD_HT_VERSION=${var.nomad_honeytoken_version}",
      "NOMAD_HT_GITHUB_TOKEN=${var.nomad_github_token}",
    ]
    execute_command = "sudo -E bash '{{ .Path }}'"
    inline          = ["bash /tmp/install-nomad.sh", "rm -f /tmp/install-nomad.sh"]
  }

  # Lets Terraform find the image by version.
  # Add to the amazon-ebs source: tags = { nomad_version = var.nomad_honeytoken_version }
}
