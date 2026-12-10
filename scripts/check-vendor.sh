#!/usr/bin/env bash
# Checks that vendor/sootmark-shell is the published sootmark-shell 0.3.0 crate
# with vendor/sootmark-shell.patch applied, and nothing else changed.
# usage: bash scripts/check-vendor.sh
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
crate=sootmark-shell-0.3.0
sha=fb16770f74ba791b7f341abd8532e9d89a747997fb4f55e09ba1566e5f0f448a  # Cargo.lock checksum before the patch
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -sSfL --retry 4 -o "$tmp/$crate.crate" "https://static.crates.io/crates/sootmark-shell/$crate.crate"
echo "$sha  $tmp/$crate.crate" | sha256sum -c -
tar -xzf "$tmp/$crate.crate" -C "$tmp"
(cd "$tmp/$crate" && patch -s -p1 < "$here/vendor/sootmark-shell.patch")
diff -r "$tmp/$crate" "$here/vendor/sootmark-shell"
echo "vendor/sootmark-shell is $crate plus vendor/sootmark-shell.patch"
