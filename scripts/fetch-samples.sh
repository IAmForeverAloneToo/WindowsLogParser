#!/usr/bin/env bash
# Download the pinned public samples listed in a lock file into a directory and
# verify every SHA-256.
#   scripts/fetch-samples.sh [dest] [lock]
# dest defaults to .samples/ and lock to tests/fixtures/samples.lock (EVTX).
# For registry samples: scripts/fetch-samples.sh .samples-registry tests/fixtures/registry-samples.lock
# A lock row with a 7th column is an .xz file upstream: the download is checked
# against column 6, decompressed (Python's lzma module), and the result checked
# against column 7.
# The samples are NOT committed to this repository; see docs/samples.md for why.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:-$here/.samples}"
lock="${2:-$here/tests/fixtures/samples.lock}"
mkdir -p "$dest"
if command -v sha256sum >/dev/null; then sha() { sha256sum "$1" | cut -d' ' -f1; }
else sha() { shasum -a 256 "$1" | cut -d' ' -f1; }; fi
py=""
for c in python3 python; do
  if command -v "$c" >/dev/null && "$c" -c 'import lzma' 2>/dev/null; then py="$c"; break; fi
done
fail=0; n=0
while IFS=$'\t' read -r local repo commit path bytes want unxz; do
  [[ -z "$local" || "$local" == \#* ]] && continue
  n=$((n+1))
  out="$dest/$local"
  mkdir -p "$(dirname "$out")"
  final="${unxz:-$want}"
  if [[ -f "$out" && "$(sha "$out")" == "$final" ]]; then continue; fi
  url="https://raw.githubusercontent.com/$repo/$commit/${path//%/%25}"
  for attempt in 1 2 3 4; do
    if curl -fsSL --retry 2 -o "$out.tmp" "$url"; then break; fi
    sleep $((attempt * 2))
  done
  got="$(sha "$out.tmp" 2>/dev/null || echo missing)"
  if [[ "$got" != "$want" ]]; then
    echo "HASH MISMATCH $local: got $got want $want ($url)" >&2; fail=1; rm -f "$out.tmp"; continue
  fi
  if [[ -n "$unxz" ]]; then
    if [[ -z "$py" ]]; then echo "fetch-samples: $local is .xz upstream and needs Python with lzma" >&2; fail=1; rm -f "$out.tmp"; continue; fi
    "$py" -I -c 'import lzma,shutil,sys; shutil.copyfileobj(lzma.open(sys.argv[1]), open(sys.argv[2], "wb"))' "$out.tmp" "$out.unxz"
    rm -f "$out.tmp"
    got="$(sha "$out.unxz")"
    if [[ "$got" != "$unxz" ]]; then
      echo "HASH MISMATCH after xz decompression $local: got $got want $unxz" >&2; fail=1; rm -f "$out.unxz"; continue
    fi
    mv "$out.unxz" "$out"
  else
    mv "$out.tmp" "$out"
  fi
done < "$lock"
if [[ $fail -ne 0 ]]; then echo "fetch-samples: FAILED" >&2; exit 1; fi
echo "fetch-samples: $n samples present in $dest with matching SHA-256"
