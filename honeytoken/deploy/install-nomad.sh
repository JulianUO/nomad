#!/usr/bin/env bash
# Installs our patched Nomad build. Used by the Packer image (preferred) and by
# instance user data as the S3 fallback.
#
#   NOMAD_HT_VERSION=2.1.1-honeytoken.1   (required, release name without "nomad_")
#   NOMAD_HT_S3_BUCKET=my-artifacts       (download with the AWS CLI from s3://<bucket>/nomad/<version>/)
#   NOMAD_HT_ZIP=/tmp/nomad.zip           (or: use a zip that is already on disk, e.g. uploaded by Packer)
#   NOMAD_HT_SHA256=<sha of the zip>      (required with NOMAD_HT_ZIP; read from SHA256SUMS otherwise)
#   NOMAD_HT_INSTALL_DIR=/usr/local/bin   (default)
set -euo pipefail

: "${NOMAD_HT_VERSION:?set NOMAD_HT_VERSION, e.g. 2.1.1-honeytoken.1}"
dir=${NOMAD_HT_INSTALL_DIR:-/usr/local/bin}
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac
zip_name="nomad_${NOMAD_HT_VERSION}_linux_${arch}.zip"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [[ -n "${NOMAD_HT_ZIP:-}" ]]; then
  : "${NOMAD_HT_SHA256:?set NOMAD_HT_SHA256 when using NOMAD_HT_ZIP}"
  cp "$NOMAD_HT_ZIP" "$work/$zip_name"
  echo "$NOMAD_HT_SHA256  $zip_name" > "$work/SHA256SUMS"
else
  : "${NOMAD_HT_S3_BUCKET:?set NOMAD_HT_S3_BUCKET or NOMAD_HT_ZIP}"
  src="s3://${NOMAD_HT_S3_BUCKET}/nomad/${NOMAD_HT_VERSION}"
  aws s3 cp "$src/$zip_name" "$work/"
  aws s3 cp "$src/nomad_${NOMAD_HT_VERSION}_SHA256SUMS" "$work/SHA256SUMS"
fi

(cd "$work" && grep " ${zip_name}\$" SHA256SUMS | sha256sum -c -)
unzip -o -q "$work/$zip_name" -d "$work/bin"
install -m 0755 "$work/bin/nomad" "$dir/nomad"

# Refuse to continue with a stock binary.
"$dir/nomad" version | tee /dev/stderr | grep -q '+honeytoken' \
  || { echo "installed nomad is not the honey token build" >&2; exit 1; }
