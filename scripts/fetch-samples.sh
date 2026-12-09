#!/usr/bin/env bash
# Download the pinned public samples listed in a lock file (default:
# tests/fixtures/samples.lock, the EVTX samples) into a directory (default:
# .samples/) and verify every SHA-256.
# usage: scripts/fetch-samples.sh [dest] [lock-file]
# The samples are NOT committed to this repository; see docs/samples.md for why.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:-$here/.samples}"
lock="${2:-$here/tests/fixtures/samples.lock}"
mkdir -p "$dest"
if command -v sha256sum >/dev/null; then sha() { sha256sum "$1" | cut -d' ' -f1; }
else sha() { shasum -a 256 "$1" | cut -d' ' -f1; }; fi
fail=0; n=0
while IFS=$'\t' read -r local repo commit path bytes want; do
  [[ -z "$local" || "$local" == \#* ]] && continue
  n=$((n+1))
  out="$dest/$local"
  mkdir -p "$(dirname "$out")"
  if [[ -f "$out" && "$(sha "$out")" == "$want" ]]; then continue; fi
  enc="${path//%/%25}"; enc="${enc//\$/%24}"
  url="https://raw.githubusercontent.com/$repo/$commit/$enc"
  for attempt in 1 2 3 4; do
    if curl -fsSL --retry 2 -o "$out.tmp" "$url"; then break; fi
    sleep $((attempt * 2))
  done
  got="$(sha "$out.tmp" 2>/dev/null || echo missing)"
  if [[ "$got" != "$want" ]]; then
    echo "HASH MISMATCH $local: got $got want $want ($url)" >&2; fail=1; rm -f "$out.tmp"; continue
  fi
  mv "$out.tmp" "$out"
done < "$lock"
if [[ $fail -ne 0 ]]; then echo "fetch-samples: FAILED" >&2; exit 1; fi
echo "fetch-samples: $n samples present in $dest with matching SHA-256"
