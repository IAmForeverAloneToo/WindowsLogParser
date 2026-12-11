#!/usr/bin/env bash
# Put a folder laid out like a Windows system volume (scripts/fetch-samples.sh
# with tests/fixtures/image-tree.lock) inside a GPT disk image, then write the
# same disk in every container format WLP reads. Test tooling only: WLP never
# runs this.
#
# usage: make-disk.sh <tree> <out-dir>
#
# The disk (<out>/disk.raw):
#   partition 1: FAT16, 32 MiB, holding Collected/System.evtx (a copy of the
#                tree's System.evtx, as on a USB stick)
#   partition 2: NTFS written by ntfs-3g, holding the whole tree plus
#                Users/alice/Documents/notes.txt (not an artifact, so the
#                default selection must leave it out) with a Zone.Identifier
#                alternate data stream
# Written from it, each read back by qemu-img or libewf and compared with the
# raw disk before this script ends:
#   disk.E01 + .E02 ...   ewfacquire, deflate, 16 MiB segments
#   disk.001 + .002 ...   split, 64 MiB segments
#   fixed.vhd dyn.vhd     qemu-img vpc (subformat fixed and dynamic)
#   dyn.vhdx              qemu-img vhdx (dynamic)
#   sparse.vmdk stream.vmdk split.vmdk (+ split-s001.vmdk ...)  qemu-img vmdk
#
# Needs: mkntfs and ntfs-3g (FUSE), mkfs.vfat and mtools, sfdisk, qemu-img,
# ewfacquire and ewfexport (ewf-tools), sha256sum.
set -euo pipefail
tree="$(cd "$1" && pwd -P)"; out="$2"
mkdir -p "$out"; out="$(cd "$out" && pwd)"; cd "$out"
rm -rf ntfs.raw fat.raw disk.raw disk.E0* disk.0* ./*.vhd ./*.vhdx ./*.vmdk m

mib=$((1024 * 1024))
tree_bytes=$(du -sb "$tree" | cut -f1)
ntfs_mib=$(( tree_bytes * 13 / 10 / mib + 32 ))
truncate -s $((ntfs_mib * mib)) ntfs.raw
mkntfs -q -F -Q -L WLPTEST -s 512 -c 4096 ntfs.raw >/dev/null 2>&1
mkdir m
ntfs-3g -o streams_interface=windows ntfs.raw m
trap 'fusermount -u "$out/m" 2>/dev/null || true' EXIT
cp -r "$tree"/. m/
printf 'not an artifact\r\n' > m/Users/alice/Documents/notes.txt
printf '[ZoneTransfer]\r\nZoneId=3\r\n' > m/Users/alice/Documents/notes.txt:Zone.Identifier
sync
fusermount -u m
trap - EXIT
rmdir m

truncate -s $((32 * mib)) fat.raw
mkfs.vfat -F 16 -n WLPUSB fat.raw >/dev/null
MTOOLS_SKIP_CHECK=1 mmd -i fat.raw ::/Collected
MTOOLS_SKIP_CHECK=1 mcopy -i fat.raw "$tree/Windows/System32/winevt/Logs/System.evtx" ::/Collected/System.evtx

# GPT: 1 MiB of table space, FAT at 1 MiB, NTFS after it, 1 MiB for the backup table.
fat_start=2048; fat_sectors=$((32 * 2048))
ntfs_start=$((fat_start + fat_sectors)); ntfs_sectors=$((ntfs_mib * 2048))
truncate -s $(( (ntfs_start + ntfs_sectors) * 512 + mib )) disk.raw
sfdisk -q disk.raw <<EOF
label: gpt
start=$fat_start, size=$fat_sectors, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
start=$ntfs_start, size=$ntfs_sectors, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
EOF
dd if=fat.raw of=disk.raw bs=512 seek=$fat_start conv=notrunc status=none
dd if=ntfs.raw of=disk.raw bs=512 seek=$ntfs_start conv=notrunc status=none
rm -f fat.raw ntfs.raw
want=$(sha256sum disk.raw | cut -d' ' -f1)
size=$(stat -c %s disk.raw)
echo "disk.raw $size bytes, SHA-256 $want"

seg=$((64 * mib))
ewfacquire -u -q -t disk -f encase6 -c deflate:fast -S $((16 * mib)) -C wlp-test -E 1 -e wlp -D "WLP disk image test" disk.raw >/dev/null
split -b $seg -d -a 3 --numeric-suffixes=1 disk.raw disk.
qemu-img convert -q -f raw -O vpc -o subformat=fixed,force_size=on disk.raw fixed.vhd
qemu-img convert -q -f raw -O vpc -o subformat=dynamic,force_size=on disk.raw dyn.vhd
qemu-img convert -q -f raw -O vhdx -o subformat=dynamic disk.raw dyn.vhdx
qemu-img convert -q -f raw -O vmdk -o subformat=monolithicSparse disk.raw sparse.vmdk
qemu-img convert -q -f raw -O vmdk -o subformat=streamOptimized disk.raw stream.vmdk
qemu-img convert -q -f raw -O vmdk -o subformat=twoGbMaxExtentSparse disk.raw split.vmdk

# Every container must read back as the raw disk, by a reader other than WLP's.
fail=0
check() { # name, sha256 of what the other reader returned
  if [[ "$2" == "$want" ]]; then echo "ok   $1"; else echo "FAIL $1: $2" >&2; fail=1; fi
}
for f in fixed.vhd dyn.vhd dyn.vhdx sparse.vmdk stream.vmdk split.vmdk; do
  fmt=$(qemu-img info --output=json "$f" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["format"])')
  qemu-img convert -f "$fmt" -O raw "$f" back.raw
  check "$f (qemu-img, $(stat -c %s back.raw) bytes)" "$(head -c "$size" back.raw | sha256sum | cut -d' ' -f1)"
  rm -f back.raw
done
ewfexport -q -u -f raw -t back disk.E01 >/dev/null 2>&1
check "disk.E01 (ewfexport)" "$(cat back.raw | sha256sum | cut -d' ' -f1)"
rm -f back.raw back.raw.info
check "disk.001 (cat)" "$(cat disk.0[0-9][0-9] | sha256sum | cut -d' ' -f1)"
[[ $fail -eq 0 ]] || { echo "make-disk: a container does not read back as the raw disk" >&2; exit 1; }
ls -l disk.raw disk.E0* disk.0* ./*.vhd ./*.vhdx ./*.vmdk
