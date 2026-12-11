#!/usr/bin/env bash
# Run WLP's Sigma evaluation and three reference tools (Zircolite, Chainsaw,
# Hayabusa) on the same pinned rules and EVTX samples, and check that every
# difference is the documented one (tests/fixtures/sigma-expected-differences.json).
# Test tooling only: none of these tools is shipped with or run by WLP.
#
# usage: tools/sigma-eval/run-references.sh <wlp-binary> <work-dir> [python]
#   python: a Python 3.13 interpreter for Zircolite (default: python3)
# Linux x86-64 only (the Chainsaw and Hayabusa release binaries are the Linux builds).
# Every download is pinned: git commits are checked after cloning, release
# assets by SHA-256, the EVTX samples by tests/fixtures/sigma-samples.lock.
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
wlp="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
work="$2"
py="${3:-python3}"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
expected="$here/tests/fixtures/sigma-expected-differences.json"
compare="$here/tools/sigma-eval/compare.py"

# Pinned references
SIGMA_TAG=r2026-07-01
SIGMA_COMMIT=552f3fee420ef232a8e5790c4fae591847e32347
ZIRCOLITE_TAG=v4.10.2
ZIRCOLITE_COMMIT=c392a005c786950f7b1d4b2dffa396820c5df4c1
CHAINSAW_URL=https://github.com/WithSecureLabs/chainsaw/releases/download/v2.18.1/chainsaw_x86_64-unknown-linux-gnu.tar.gz
CHAINSAW_SHA256=903c993dcf43455992863437b0215e6d79a7746d6a362c50401ed3373073f901
CHAINSAW_TAG=v2.18.1
CHAINSAW_COMMIT=a9501263afe05c6ecc7bb9d04e492f9492dfadb4
HAYABUSA_URL=https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.2/hayabusa-4.5.2-lin-x64-gnu.zip
HAYABUSA_SHA256=2e8b61c3ec33bb28648c8449a312a8cf83883052be8994cec6e811a65f12680f

clone() { # url tag commit dir
  if [[ ! -d "$4/.git" ]]; then git -c advice.detachedHead=false clone -q --depth 1 --branch "$2" "$1" "$4"; fi
  local got; got="$(git -C "$4" rev-parse HEAD)"
  if [[ "$got" != "$3" ]]; then echo "$1 $2 is $got, expected $3" >&2; exit 1; fi
}
fetch() { # url sha256 file
  if [[ ! -f "$3" ]]; then curl -fsSL --retry 3 -o "$3.tmp" "$1" && mv "$3.tmp" "$3"; fi
  echo "$2  $3" | sha256sum -c --quiet -
}

echo "== pinned EVTX samples and Sigma rules"
bash "$here/scripts/fetch-samples.sh" "$work/samples" "$here/tests/fixtures/sigma-samples.lock"
evtx="$work/samples/eas"
clone https://github.com/SigmaHQ/sigma.git "$SIGMA_TAG" "$SIGMA_COMMIT" "$work/sigma"
SIGMA_DIRS=(rules rules-threat-hunting rules-emerging-threats rules-dfir rules-compliance rules-placeholder)

echo "== WLP on the SigmaHQ rules"
# relative arguments, run from the work directory, so that the outputs do not
# depend on where the work directory is (CI compares them with a native Windows run)
rm -rf "$work/wlp-sigmahq"
args=()
for d in "${SIGMA_DIRS[@]}"; do args+=(--sigma "sigma/$d"); done
(cd "$work" && "$wlp" timeline samples/eas --out wlp-sigmahq "${args[@]}")
sed -n '/^## Sigma rules/,/^### Rules with hits/p' "$work/wlp-sigmahq/report.md"

echo "== Zircolite $ZIRCOLITE_TAG (pySigma) on the same rules"
clone https://github.com/wagga40/Zircolite.git "$ZIRCOLITE_TAG" "$ZIRCOLITE_COMMIT" "$work/zircolite"
if [[ ! -x "$work/zvenv/bin/python" ]]; then
  "$py" -m venv "$work/zvenv"
  "$work/zvenv/bin/python" -m pip install -q -r "$here/tools/sigma-eval/requirements-zircolite.txt"
fi
zrules=()
for d in rules/windows rules-threat-hunting/windows rules-emerging-threats rules-dfir rules-compliance rules-placeholder; do
  zrules+=(-r "$work/sigma/$d")
done
mkdir -p "$work/zircolite-out"
for run in sysmon audit; do
  if [[ "$run" == sysmon ]]; then pipes=(-p sysmon -p windows-logsources); else pipes=(-p windows-audit -p windows-logsources); fi
  (cd "$work/zircolite-out" && "$work/zvenv/bin/python" -s -E "$work/zircolite/zircolite.py" --events "$evtx" \
     "${zrules[@]}" "${pipes[@]}" -o "z_$run.json" -l "z_$run.log" -q)
done

echo "== Chainsaw $CHAINSAW_TAG on the same rules (its own mapping file)"
mkdir -p "$work/chainsaw"
fetch "$CHAINSAW_URL" "$CHAINSAW_SHA256" "$work/chainsaw/chainsaw.tar.gz"
tar -xzf "$work/chainsaw/chainsaw.tar.gz" -C "$work/chainsaw"
cs="$work/chainsaw/chainsaw/chainsaw"
clone https://github.com/WithSecureLabs/chainsaw.git "$CHAINSAW_TAG" "$CHAINSAW_COMMIT" "$work/chainsaw-src"
csrules=()
for d in rules rules-threat-hunting rules-emerging-threats rules-compliance rules-placeholder; do csrules+=(-s "$work/sigma/$d"); done
"$cs" hunt "$evtx" "${csrules[@]}" --mapping "$work/chainsaw-src/mappings/sigma-event-logs-all.yml" \
  --jsonl -o "$work/chainsaw/hits.jsonl" --skip-errors -q

echo "== Hayabusa 4.5.2 on its own converted Sigma rules, and WLP on the same rules"
mkdir -p "$work/hayabusa"
fetch "$HAYABUSA_URL" "$HAYABUSA_SHA256" "$work/hayabusa/hayabusa.zip"
rm -rf "$work/hayabusa/x" && mkdir -p "$work/hayabusa/x"
(cd "$work/hayabusa/x" && unzip -q ../hayabusa.zip)
hb="$work/hayabusa/x/hayabusa-4.5.2-lin-x64-gnu"
chmod +x "$hb"
# every rule, every status, no exclusion list: the comparison is about matching
cp -r "$work/hayabusa/x/rules/config" "$work/hayabusa/config"
: > "$work/hayabusa/config/exclude_rules.txt"
(cd "$work/hayabusa/x" && "$hb" dfir-timeline -d "$evtx" -r rules/sigma -c "$work/hayabusa/config" \
   -w -n -u -D -A -a -U -O -C -q -K -N -o "$work/hayabusa/hits.jsonl" -t jsonl -p verbose > "$work/hayabusa/stdout.txt")
rm -rf "$work/wlp-hayabusa-rules"
"$wlp" timeline "$evtx" --out "$work/wlp-hayabusa-rules" --sigma "$work/hayabusa/x/rules/sigma" > /dev/null

echo "== comparisons"
rc=0
"$py" -I "$compare" zircolite "$work/wlp-sigmahq" "$work/zircolite-out/z_sysmon.json" "$work/zircolite-out/z_audit.json" "$expected" || rc=1
"$py" -I "$compare" chainsaw "$work/wlp-sigmahq" "$work/chainsaw/hits.jsonl" "$expected" || rc=1
"$py" -I "$compare" hayabusa "$work/wlp-hayabusa-rules" "$work/hayabusa/hits.jsonl" "$expected" || rc=1
exit $rc
