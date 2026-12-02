#!/usr/bin/env bash
# Copyright IBM Corp. 2015, 2026
# SPDX-License-Identifier: BUSL-1.1
# Installs our patched Nomad build from its GitHub release. Used by the Packer
# image (preferred) and by instance user data as the fallback.
#
#   NOMAD_HT_VERSION=2.1.2-dev-honeytoken.1 (required; release tag is honeytoken-2.1.2-1)
#   NOMAD_HT_REPO=JulianUO/nomad          (default)
#   NOMAD_HT_GITHUB_TOKEN=...             (only while the repo is private; needs read access to it)
#   NOMAD_HT_ZIP=/tmp/nomad.zip           (or: use a zip already on disk, e.g. uploaded by Packer)
#   NOMAD_HT_SHA256=<sha of the zip>      (required with NOMAD_HT_ZIP; read from SHA256SUMS otherwise)
#   NOMAD_HT_INSTALL_DIR=/usr/local/bin   (default)
set -euo pipefail

: "${NOMAD_HT_VERSION:?set NOMAD_HT_VERSION, e.g. 2.1.2-dev-honeytoken.1}"
[[ "$NOMAD_HT_VERSION" =~ ^([0-9]+\.[0-9]+\.[0-9]+)(-[a-z0-9.]+)?-honeytoken\.([0-9]+)$ ]] \
  || { echo "NOMAD_HT_VERSION must look like 2.1.2-dev-honeytoken.1" >&2; exit 1; }
tag="honeytoken-${BASH_REMATCH[1]}-${BASH_REMATCH[3]}"
repo=${NOMAD_HT_REPO:-JulianUO/nomad}
dir=${NOMAD_HT_INSTALL_DIR:-/usr/local/bin}
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac
zip_name="nomad_${NOMAD_HT_VERSION}_linux_${arch}.zip"
sums_name="nomad_${NOMAD_HT_VERSION}_SHA256SUMS"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() { # fetch <release asset name> <output>
  if [[ -z "${NOMAD_HT_GITHUB_TOKEN:-}" ]]; then
    curl -fsSL --retry 5 -o "$2" "https://github.com/${repo}/releases/download/${tag}/$1"
  else
    # Private repo: find the asset id through the API, then download it.
    local id
    id=$(curl -fsSL --retry 5 -H "Authorization: Bearer ${NOMAD_HT_GITHUB_TOKEN}" \
          "https://api.github.com/repos/${repo}/releases/tags/${tag}" \
        | tr -d '\n' | grep -o "\"url\": *\"[^\"]*/releases/assets/[0-9]*\"[^}]*\"name\": *\"$1\"" \
        | grep -o 'assets/[0-9]*' | cut -d/ -f2)
    [[ -n "$id" ]] || { echo "asset $1 not found in release $tag" >&2; exit 1; }
    curl -fsSL --retry 5 -H "Authorization: Bearer ${NOMAD_HT_GITHUB_TOKEN}" \
      -H "Accept: application/octet-stream" -o "$2" \
      "https://api.github.com/repos/${repo}/releases/assets/${id}"
  fi
}

if [[ -n "${NOMAD_HT_ZIP:-}" ]]; then
  : "${NOMAD_HT_SHA256:?set NOMAD_HT_SHA256 when using NOMAD_HT_ZIP}"
  cp "$NOMAD_HT_ZIP" "$work/$zip_name"
  echo "$NOMAD_HT_SHA256  $zip_name" > "$work/SHA256SUMS"
else
  fetch "$zip_name" "$work/$zip_name"
  fetch "$sums_name" "$work/SHA256SUMS"
fi

(cd "$work" && grep " ${zip_name}\$" SHA256SUMS | sha256sum -c -)
unzip -o -q "$work/$zip_name" -d "$work/bin"
install -m 0755 "$work/bin/nomad" "$dir/nomad"

# Refuse to continue with a stock binary.
"$dir/nomad" version | tee /dev/stderr | grep -q '+honeytoken' \
  || { echo "installed nomad is not the honey token build" >&2; exit 1; }
