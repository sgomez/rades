#!/usr/bin/env bash
# Fetches libxml2's C14N cases and the W3C's C14N 1.1 vectors, at pinned versions, into $1.
set -euo pipefail

LIBXML2_TAG="v2.13.5"
LIBXML2_COMMIT="de918d45e1b2276a28a4cd32bcf556bef65284e4"
W3C="https://www.w3.org/TR/2008/NOTE-xmldsig2ed-tests-20080610/c14n11"
W3C_CASES=(
  xmllang-1 xmllang-2 xmllang-3 xmllang-4
  xmlspace-1 xmlspace-2 xmlspace-3 xmlspace-4
  xmlid-1 xmlid-2
  xmlbase-prop-1 xmlbase-prop-2 xmlbase-prop-3 xmlbase-prop-4 xmlbase-prop-5 xmlbase-prop-6
  xmlbase-prop-7
  xmlbase-c14n11spec-102 xmlbase-c14n11spec2-102 xmlbase-c14n11spec3-103
)
W3C_INPUTS=(xmllang xmlspace xmlid xmlbase-prop xmlbase-c14n11spec xmlbase-c14n11spec2 xmlbase-c14n11spec3)

dir="${1:?usage: c14n-vectors.sh <dir>}"
mkdir -p "$dir"

if [ ! -d "$dir/libxml2" ]; then
  git clone --quiet --depth 1 --branch "$LIBXML2_TAG" \
    https://gitlab.gnome.org/GNOME/libxml2.git "$dir/libxml2" 2>/dev/null
fi
actual=$(git -C "$dir/libxml2" rev-parse HEAD)
if [ "$actual" != "$LIBXML2_COMMIT" ]; then
  echo "libxml2 is at $actual, not $LIBXML2_COMMIT" >&2
  exit 1
fi

mkdir -p "$dir/w3c/appendixa"
fetch() {
  [ -f "$dir/w3c/$1" ] || curl -sSfL -o "$dir/w3c/$1" "$W3C/$1"
}
for case in "${W3C_CASES[@]}"; do
  fetch "$case.xpath"
  fetch "$case.output"
done
for input in "${W3C_INPUTS[@]}"; do
  fetch "$input-input.xml"
done
fetch appendixa/inputs.txt
fetch appendixa/outputs.txt
