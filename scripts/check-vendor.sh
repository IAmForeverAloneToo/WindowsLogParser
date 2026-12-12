#!/usr/bin/env bash
# Checks that each vendored crate is the published crate with its patch
# applied, and nothing else changed:
#   vendor/sootmark-shell   = sootmark-shell 0.3.0  + vendor/sootmark-shell.patch
#   vendor/outlook-pst-ost  = outlook-pst-ost 1.3.0 + vendor/outlook-pst-ost.patch
#   vendor/notatin          = notatin at git commit ae3a706 (the files Cargo
#                             builds from) + vendor/notatin.patch
# usage: bash scripts/check-vendor.sh
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# name version sha256-of-the-.crate (its Cargo.lock checksum before the patch)
while read -r name version sha; do
  crate="$name-$version"
  curl -sSfL --retry 4 -o "$tmp/$crate.crate" "https://static.crates.io/crates/$name/$crate.crate"
  echo "$sha  $tmp/$crate.crate" | sha256sum -c -
  tar -xzf "$tmp/$crate.crate" -C "$tmp"
  (cd "$tmp/$crate" && patch -s -p1 < "$here/vendor/$name.patch")
  diff -r "$tmp/$crate" "$here/vendor/$name"
  echo "vendor/$name is $crate plus vendor/$name.patch"
done <<'EOF'
sootmark-shell 0.3.0 fb16770f74ba791b7f341abd8532e9d89a747997fb4f55e09ba1566e5f0f448a
outlook-pst-ost 1.3.0 83722b792776c835b53bbdcc5bc781a0fc7c35e6e7266c593fa4af3dcb0475ab
EOF
# notatin is a git dependency (Cargo.toml): the commit id is the check that
# the files are the ones pinned. Cargo builds from these files and folders
# of it; test data, the Python binding and CI files are not vendored.
rev=ae3a70611bc37b2ca04637671ceb14ccab9d5a87
git init -q "$tmp/notatin-git"
git -C "$tmp/notatin-git" fetch -q --depth 1 https://github.com/strozfriedberg/notatin "$rev"
git -C "$tmp/notatin-git" -c core.autocrlf=false checkout -q FETCH_HEAD
test "$(git -C "$tmp/notatin-git" rev-parse HEAD)" = "$rev"
mkdir "$tmp/notatin"
for p in Cargo.toml LICENSE README.md src bin benches; do cp -R "$tmp/notatin-git/$p" "$tmp/notatin/"; done
(cd "$tmp/notatin" && patch -s -p1 < "$here/vendor/notatin.patch")
diff -r "$tmp/notatin" "$here/vendor/notatin"
echo "vendor/notatin is notatin $rev plus vendor/notatin.patch"
