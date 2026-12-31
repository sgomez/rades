#!/usr/bin/env bash
# Fetches NIST's PKITS, checks its hash and unzips it into $1/data.
set -euo pipefail

URL="https://csrc.nist.gov/csrc/media/projects/pki-testing/documents/PKITS_data.zip"
SHA256="592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665"

dir="${1:?usage: pkits.sh <dir>}"
mkdir -p "$dir"

zip="$dir/PKITS_data.zip"
[ -f "$zip" ] || curl -sSfL -o "$zip" "$URL"
if ! echo "$SHA256  $zip" | sha256sum --check --quiet; then
  echo "$zip is not the PKITS expected" >&2
  exit 1
fi

rm -rf "$dir/data"
unzip -q "$zip" -d "$dir/data"
