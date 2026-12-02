# Deploying the patched Nomad

1. **Build.** Tag the branch `honeytoken-<nomad version>-<rev>` (for example
   `honeytoken-2.1.2-1`). `.github/workflows/honeytoken-release.yml` builds
   linux amd64/arm64 zips with the UI and publishes them with a SHA256SUMS file
   as a GitHub release. Once the repo is public they download without auth from
   `https://github.com/JulianUO/nomad/releases/download/honeytoken-2.1.2-1/nomad_2.1.2-dev-honeytoken.1_linux_amd64.zip`.
   The binary reports `Nomad v2.1.2-dev+honeytoken.1`.
2. **Image (preferred).** `packer/nomad-honeytoken.pkr.hcl` shows the
   provisioners that replace the stock Nomad install. `install-nomad.sh`
   verifies the checksum and refuses a binary that is not the honeytoken build.
3. **Terraform.** `terraform/nomad-server-cluster.tf` picks the AMI by its
   `nomad_version` tag, or with `nomad_binary_source = "github"` installs the
   binary at boot from the GitHub release.

While the repo is private, `install-nomad.sh` needs `NOMAD_HT_GITHUB_TOKEN`
(read access to the repo), or a zip passed in with `NOMAD_HT_ZIP`.

Clients need the patched binary too: the honey `VAULT_TOKEN`/`NOMAD_TOKEN`
injection runs in the client task runner. Servers need it for the
`NOMAD_TOKEN` guard on their HTTP API.

To pick up newer upstream Nomad: merge upstream main into this fork's main,
check the honeytoken tests still pass, then tag
`honeytoken-<X.Y.Z from version/version.go>-<rev>`.
