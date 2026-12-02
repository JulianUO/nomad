# Copyright IBM Corp. 2015, 2026
# SPDX-License-Identifier: BUSL-1.1

# Example only: pieces to add to the nomad-server-cluster module.
#
# Preferred: the AMI already contains the patched Nomad (see ../packer).
# Fallback:  nomad_binary_source = "github" downloads it at boot from the
#            GitHub release. Needs the repo to be public (or a token) and
#            outbound HTTPS to github.com from the instances.
# Copy ../install-nomad.sh into the module directory for the fallback.

variable "nomad_binary_source" {
  type        = string
  default     = "ami"
  description = "\"ami\": the patched Nomad is baked into the image. \"github\": download it at boot."
  validation {
    condition     = contains(["ami", "github"], var.nomad_binary_source)
    error_message = "nomad_binary_source must be \"ami\" or \"github\"."
  }
}

variable "nomad_honeytoken_version" {
  type        = string
  description = "e.g. 2.1.2-dev-honeytoken.1"
}

variable "nomad_release_repo" {
  type    = string
  default = "JulianUO/nomad"
}

# Pick the image Packer built for this version.
data "aws_ami" "nomad" {
  most_recent = true
  owners      = ["self"]
  filter {
    name   = "tag:nomad_version"
    values = [var.nomad_honeytoken_version]
  }
}

locals {
  # Prepend to the module's existing user data, before Nomad is configured and started.
  nomad_install_user_data = var.nomad_binary_source == "github" ? join("\n", [
    "#!/usr/bin/env bash",
    "set -euo pipefail",
    "export NOMAD_HT_VERSION='${var.nomad_honeytoken_version}'",
    "export NOMAD_HT_REPO='${var.nomad_release_repo}'",
    file("${path.module}/install-nomad.sh"),
  ]) : ""
}

# In the existing launch template:
#   image_id  = var.nomad_binary_source == "ami" ? data.aws_ami.nomad.id : <base image without Nomad>
#   user_data = base64encode(join("\n", [local.nomad_install_user_data, <existing user data>]))
