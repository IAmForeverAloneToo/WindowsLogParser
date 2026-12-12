#!/usr/bin/env bash
# Download the pinned public samples listed in a lock file (default:
# tests/fixtures/samples.lock, the EVTX and $MFT samples) into a directory
# (default: .samples/) and verify every SHA-256.
# usage: scripts/fetch-samples.sh [dest] [lock-file]
# For registry samples: scripts/fetch-samples.sh .samples-registry tests/fixtures/registry-samples.lock
# For pivot samples:    scripts/fetch-samples.sh .samples-pivots tests/fixtures/pivot-samples.lock
# For Prefetch, LNK, jump list and Recycle Bin samples:
#                       scripts/fetch-samples.sh .samples-shell tests/fixtures/shell-samples.lock
# A lock row with a 7th column is an .xz file upstream: the download is checked
# against column 6, decompressed (Python's lzma module), and the result checked
# against column 7. A 7th column of the form zip:<member>|<sha256> means the
# upstream file is a ZIP archive: the download is checked against column 6,
# the named member is extracted (Python's zipfile module) and checked against
# the SHA-256 after the "|". A 7th column 7z:<member>|<sha256> is the same for
# a 7-Zip archive (extracted with the 7z command, 7-Zip or p7zip). An archive
# is downloaded once per run.
# For SRUM databases:   scripts/fetch-samples.sh .samples-srum tests/fixtures/srum-samples.lock
# A 7th column gz:<sha256> means the upstream file is gzip-compressed: the download is checked
# against column 6, decompressed (Python's gzip module) and checked against the SHA-256. A repo
# column lfs:<owner>/<repo> names a file the repository keeps in Git LFS: it is downloaded from
# media.githubusercontent.com, which serves the LFS object, not the pointer.
# For Windows Timeline, push notification and WebCache databases:
#                       scripts/fetch-samples.sh .samples-winact tests/fixtures/winact-samples.lock
# For PCA, SetupAPI, firewall, transcript and Defender samples:
#                       scripts/fetch-samples.sh .samples-logs tests/fixtures/logs-samples.lock
# The samples are NOT committed to this repository; see docs/samples.md for why.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
dest="${1:-$here/.samples}"
lock="${2:-$here/tests/fixtures/samples.lock}"
mkdir -p "$dest"
# Hash from stdin: given a file name, sha256sum prefixes the line with a backslash when the name
# holds one, which a Windows path such as $RUNNER_TEMP (D:\a\_temp) does.
if command -v sha256sum >/dev/null; then sha() { sha256sum < "$1" | cut -d' ' -f1; }
else sha() { shasum -a 256 < "$1" | cut -d' ' -f1; }; fi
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
  member=""; archive=""
  if [[ "$unxz" == gz:* ]]; then
    archive=gz; unxz="${unxz#gz:}"
  elif [[ "$unxz" == zip:* || "$unxz" == 7z:* ]]; then
    archive="${unxz%%:*}"; member="${unxz#*:}"; unxz="${member##*|}"; member="${member%|*}"
  fi
  final="${unxz:-$want}"
  if [[ -f "$out" && "$(sha "$out")" == "$final" ]]; then continue; fi
  if [[ -n "$py" ]]; then
    enc="$("$py" -I -c 'import sys, urllib.parse; sys.stdout.write(urllib.parse.quote(sys.argv[1]))' "$path")"
  else
    enc="${path//%/%25}"; enc="${enc//\$/%24}"; enc="${enc// /%20}"
  fi
  if [[ "$repo" == lfs:* ]]; then
    url="https://media.githubusercontent.com/media/${repo#lfs:}/$commit/$enc"
  else
    url="https://raw.githubusercontent.com/$repo/$commit/$enc"
  fi
  cache="$dest/.zip-cache/$want"
  if [[ -n "$member" && -f "$cache" ]]; then cp "$cache" "$out.tmp"; else
  for attempt in 1 2 3 4; do
    if curl -fsSL --retry 2 -o "$out.tmp" "$url"; then break; fi
    sleep $((attempt * 2))
  done
  fi
  got="$(sha "$out.tmp" 2>/dev/null || echo missing)"
  if [[ "$got" != "$want" ]]; then
    echo "HASH MISMATCH $local: got $got want $want ($url)" >&2; fail=1; rm -f "$out.tmp"; continue
  fi
  if [[ "$archive" == gz ]]; then
    if [[ -z "$py" ]]; then echo "fetch-samples: $local is gzip-compressed upstream and needs Python" >&2; fail=1; rm -f "$out.tmp"; continue; fi
    "$py" -I -c 'import gzip,shutil,sys; shutil.copyfileobj(gzip.open(sys.argv[1]), open(sys.argv[2], "wb"))' "$out.tmp" "$out.gunzip"
    rm -f "$out.tmp"
    got="$(sha "$out.gunzip")"
    if [[ "$got" != "$unxz" ]]; then
      echo "HASH MISMATCH after gzip decompression $local: got $got want $unxz" >&2; fail=1; rm -f "$out.gunzip"; continue
    fi
    mv "$out.gunzip" "$out"
  elif [[ "$archive" == 7z ]]; then
    if ! command -v 7z >/dev/null; then echo "fetch-samples: $local is inside a 7-Zip archive upstream and needs the 7z command" >&2; fail=1; rm -f "$out.tmp"; continue; fi
    mkdir -p "$dest/.zip-cache"; [[ -f "$cache" ]] || cp "$out.tmp" "$cache"
    7z x -so "$out.tmp" "$member" > "$out.unzip" 2>/dev/null || true
    rm -f "$out.tmp"
    got="$(sha "$out.unzip")"
    if [[ "$got" != "$unxz" ]]; then
      echo "HASH MISMATCH after extracting $local from the 7-Zip archive: got $got want $unxz" >&2; fail=1; rm -f "$out.unzip"; continue
    fi
    mv "$out.unzip" "$out"
  elif [[ -n "$member" ]]; then
    if [[ -z "$py" ]]; then echo "fetch-samples: $local is inside a ZIP upstream and needs Python" >&2; fail=1; rm -f "$out.tmp"; continue; fi
    mkdir -p "$dest/.zip-cache"; [[ -f "$cache" ]] || cp "$out.tmp" "$cache"
    "$py" -I -c 'import shutil,sys,zipfile; shutil.copyfileobj(zipfile.ZipFile(sys.argv[1]).open(sys.argv[2]), open(sys.argv[3], "wb"))' "$out.tmp" "$member" "$out.unzip"
    rm -f "$out.tmp"
    got="$(sha "$out.unzip")"
    if [[ "$got" != "$unxz" ]]; then
      echo "HASH MISMATCH after unzipping $local: got $got want $unxz" >&2; fail=1; rm -f "$out.unzip"; continue
    fi
    mv "$out.unzip" "$out"
  elif [[ -n "$unxz" ]]; then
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
rm -rf "$dest/.zip-cache"
if [[ $fail -ne 0 ]]; then echo "fetch-samples: FAILED" >&2; exit 1; fi
echo "fetch-samples: $n samples present in $dest with matching SHA-256"
