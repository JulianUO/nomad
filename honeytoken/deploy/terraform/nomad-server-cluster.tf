# Example only: pieces to add to the nomad-server-cluster module.
#
# Preferred: the AMI already contains the patched Nomad (see ../packer).
# Fallback:  nomad_binary_source = "s3" installs it at boot from S3 instead.
# Copy ../install-nomad.sh into the module directory for the S3 fallback.

variable "nomad_binary_source" {
  type        = string
  default     = "ami"
  description = "\"ami\": the patched Nomad is baked into the image. \"s3\": download it at boot."
  validation {
    condition     = contains(["ami", "s3"], var.nomad_binary_source)
    error_message = "nomad_binary_source must be \"ami\" or \"s3\"."
  }
}

variable "nomad_honeytoken_version" {
  type        = string
  description = "e.g. 2.1.1-honeytoken.1"
}

variable "nomad_artifact_bucket" {
  type    = string
  default = ""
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
  nomad_install_user_data = var.nomad_binary_source == "s3" ? join("\n", [
    "#!/usr/bin/env bash",
    "set -euo pipefail",
    "export NOMAD_HT_VERSION='${var.nomad_honeytoken_version}'",
    "export NOMAD_HT_S3_BUCKET='${var.nomad_artifact_bucket}'",
    file("${path.module}/install-nomad.sh"),
  ]) : ""
}

# Only needed for the S3 fallback: let the instances read the artifacts.
data "aws_iam_policy_document" "nomad_artifacts" {
  count = var.nomad_binary_source == "s3" ? 1 : 0
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::${var.nomad_artifact_bucket}/nomad/${var.nomad_honeytoken_version}/*"]
  }
}

resource "aws_iam_role_policy" "nomad_artifacts" {
  count  = var.nomad_binary_source == "s3" ? 1 : 0
  name   = "nomad-honeytoken-artifacts"
  role   = aws_iam_role.nomad_server.id # the module's existing instance role
  policy = data.aws_iam_policy_document.nomad_artifacts[0].json
}

# In the existing launch template:
#   image_id  = var.nomad_binary_source == "ami" ? data.aws_ami.nomad.id : <base image without Nomad>
#   user_data = base64encode(join("\n", [local.nomad_install_user_data, <existing user data>]))
