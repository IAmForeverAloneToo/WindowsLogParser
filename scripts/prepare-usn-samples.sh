#!/usr/bin/env bash
# Build the USN sample evidence tree from samples fetched with
#   scripts/fetch-samples.sh <fetched> tests/fixtures/usn-samples.lock
# usage: scripts/prepare-usn-samples.sh <fetched> <tree>
#
# The tree is laid out like collected evidence (one directory per volume):
#   SZECHUAN/C/$MFT, SZECHUAN/C/$Extend/$J   (DFIR Artifact Museum, via MFTECmd; gunzipped)
#   NARCOS/C/$Extend/$J                      (omerbenamram/mft, no $MFT: paths stay unresolved)
#   PLASO/vol/$MFT, PLASO/vol/$Extend/$J     (extracted from plaso's usnjrnl.qcow2 with
#                                             qemu-img and The Sleuth Kit's icat)
#   PB/$UsnJrnl_$J                           (USN-Journal-Parser test journal, unzipped)
# Every derived file is checked against the SHA-256 below, so the tree is the
# same wherever it is built. Without qemu-img and icat the script fails rather
# than leave PLASO out.
# usage: scripts/prepare-usn-samples.sh --verify <tree>   (only check an existing tree)
set -euo pipefail
src="$1"; tree="$2"
if command -v sha256sum >/dev/null; then sha() { sha256sum "$1" | cut -d' ' -f1; }
else sha() { shasum -a 256 "$1" | cut -d' ' -f1; }; fi
check() {
  local got; got="$(sha "$1")"
  if [[ "$got" != "$2" ]]; then echo "HASH MISMATCH $1: got $got want $2" >&2; exit 1; fi
}
verify_tree() {
  check "$tree/SZECHUAN/C/\$Extend/\$J" 3927fdb4559997abec7d46f83ef9481607808ae79a5dae574799e2dbb5332d15
  check "$tree/SZECHUAN/C/\$MFT" 9b3f9775b9578ab08998abf9ea2cf42a8eaa4589eb25840e25f8ad3987ef2261
  check "$tree/NARCOS/C/\$Extend/\$J" 52e610a3f13df476f40c9fb0fffb9ecbd94f4f41066c788554c8b482c32c867a
  check "$tree/PB/\$UsnJrnl_\$J" f97b1c0c153b81725c165dff564c513009c1e1bc62b23933e4ce72b57e715e7e
  check "$tree/PLASO/vol/\$MFT" ae9d45b46adef90ec765c98a36bead08aae0e3010c595a85456b04ab9b17da1c
  check "$tree/PLASO/vol/\$Extend/\$J" a7a4d536b6a5e2008b070cfea1832f57ff3c99de04380285651e00f420853b6f
  local n; n="$(find "$tree" -type f | wc -l | tr -d ' ')"
  if [[ "$n" != 6 ]]; then echo "tree has $n files, expected 6" >&2; exit 1; fi
}
if [[ "$src" == "--verify" ]]; then verify_tree; echo "prepare-usn-samples: $tree verified"; exit 0; fi
mkdir -p "$tree/SZECHUAN/C/\$Extend" "$tree/NARCOS/C/\$Extend" "$tree/PLASO/vol/\$Extend" "$tree/PB"
gzip -dc "$src/mftecmd/StolenSzechuan/\$J.gz" > "$tree/SZECHUAN/C/\$Extend/\$J"
gzip -dc "$src/mftecmd/StolenSzechuan/\$MFT_directories.gz" > "$tree/SZECHUAN/C/\$MFT"
check "$tree/SZECHUAN/C/\$Extend/\$J" 3927fdb4559997abec7d46f83ef9481607808ae79a5dae574799e2dbb5332d15
check "$tree/SZECHUAN/C/\$MFT" 9b3f9775b9578ab08998abf9ea2cf42a8eaa4589eb25840e25f8ad3987ef2261
cp "$src/omerbenamram-mft/narcos-head.J" "$tree/NARCOS/C/\$Extend/\$J"
python3 -I -c 'import sys, zipfile; open(sys.argv[2], "wb").write(zipfile.ZipFile(sys.argv[1]).read("usnjrnl.bin"))' \
  "$src/usn-journal-parser/usnjrnl.zip" "$tree/PB/\$UsnJrnl_\$J"
check "$tree/PB/\$UsnJrnl_\$J" f97b1c0c153b81725c165dff564c513009c1e1bc62b23933e4ce72b57e715e7e
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
qemu-img convert -O raw "$src/plaso/usnjrnl.qcow2" "$work/usnjrnl.raw"
# The NTFS volume starts at sector 63; $UsnJrnl is MFT entry 29 and $J its attribute 128-3.
icat -o 63 "$work/usnjrnl.raw" 0 > "$tree/PLASO/vol/\$MFT"
icat -o 63 "$work/usnjrnl.raw" 29-128-3 > "$tree/PLASO/vol/\$Extend/\$J"
check "$tree/PLASO/vol/\$MFT" ae9d45b46adef90ec765c98a36bead08aae0e3010c595a85456b04ab9b17da1c
check "$tree/PLASO/vol/\$Extend/\$J" a7a4d536b6a5e2008b070cfea1832f57ff3c99de04380285651e00f420853b6f
# libfsntfs's own reading of the same volume, for tools/verify_usn.py --fsntfsinfo
if [[ -n "${FSNTFSINFO_OUT:-}" ]]; then
  fsntfsinfo -o $((63 * 512)) -U "$work/usnjrnl.raw" > "$FSNTFSINFO_OUT"
fi
verify_tree
echo "prepare-usn-samples: tree ready in $tree"
