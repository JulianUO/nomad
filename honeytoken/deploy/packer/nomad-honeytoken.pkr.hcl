# Example only: merge these pieces into the existing Nomad server/client Packer
# template. Replace the step that installs stock Nomad (releases.hashicorp.com
# download or the hashicorp apt/yum repo) with the provisioners below.

variable "nomad_honeytoken_version" {
  type        = string
  description = "Release name from the honeytoken-release workflow, e.g. 2.1.1-honeytoken.1"
}

variable "nomad_artifact_bucket" {
  type        = string
  description = "S3 bucket the workflow uploads to (repo variable HONEYTOKEN_S3_BUCKET)"
}

# Inside the existing build { } block:
build {
  # sources = [...existing amazon-ebs source...]

  provisioner "file" {
    source      = "honeytoken/deploy/install-nomad.sh"
    destination = "/tmp/install-nomad.sh"
  }

  # The Packer builder instance needs s3:GetObject on
  # arn:aws:s3:::<bucket>/nomad/* (temporary_iam_instance_profile_policy_document
  # or iam_instance_profile on the amazon-ebs source). If the image has no AWS
  # CLI, download the zip on the Packer host instead and pass it with a "file"
  # provisioner plus NOMAD_HT_ZIP / NOMAD_HT_SHA256.
  provisioner "shell" {
    environment_vars = [
      "NOMAD_HT_VERSION=${var.nomad_honeytoken_version}",
      "NOMAD_HT_S3_BUCKET=${var.nomad_artifact_bucket}",
    ]
    execute_command = "sudo -E bash '{{ .Path }}'"
    inline          = ["bash /tmp/install-nomad.sh", "rm -f /tmp/install-nomad.sh"]
  }

  # Lets Terraform find the image by version.
  # Add to the amazon-ebs source: tags = { nomad_version = var.nomad_honeytoken_version }
}
