#!/usr/bin/env bash
# Evaluation only: write an NTFS volume with ntfs-3g holding the cases a
# reader gets wrong (compressed, sparse, fragmented and resident files,
# alternate data streams, hard links, Unicode names, a folder big enough
# for an index allocation), then wrap it in a GPT disk.
# usage: make-volume.sh <out-dir>   (needs ntfs-3g, FUSE, sfdisk, setfattr)
# Writes <out>/volume.raw (the NTFS volume) and <out>/disk.raw (GPT: an
# empty 4 MiB partition, then the volume at 8 MiB).
set -euo pipefail
out="$1"; mkdir -p "$out"; cd "$out"
rm -f volume.raw disk.raw
truncate -s 96M volume.raw
mkntfs -q -F -Q -L evalvol -s 512 -c 4096 volume.raw >/dev/null 2>&1
mkdir -p m
ntfs-3g -o streams_interface=windows,compression volume.raw m
trap 'fusermount -u m 2>/dev/null || true' EXIT
seed() { python3 -c "import random,sys; r=random.Random($1); sys.stdout.buffer.write(bytes(r.getrandbits(8) for _ in range($2)))"; }
mkdir -p m/Windows/System32/winevt/Logs m/Users/alice/Documents m/big m/Compressed m/deep/a/b/c/d/e/f
# resident, boundary and empty files
printf 'tiny' > m/Users/alice/Documents/tiny.txt
seed 1 600 > m/Users/alice/Documents/near-resident.bin
: > m/Users/alice/Documents/empty.txt
# Unicode names
printf 'unicode' > "m/Users/alice/Documents/résumé — 履歴書.txt"
printf 'deep' > m/deep/a/b/c/d/e/f/leaf.txt
# fragmentation: interleave two growing files, then delete one
for i in $(seq 1 40); do seed $i 65536 >> m/big/frag.bin; seed $((i+100)) 65536 >> m/big/filler.bin; done
rm m/big/filler.bin
for i in $(seq 41 60); do seed $i 65536 >> m/big/frag.bin; done
seed 7 3000000 > m/big/large.bin
# sparse file: 8 MiB hole then data
python3 - <<'EOF'
with open("m/big/sparse.bin", "wb") as f:
    f.seek(8 * 1024 * 1024); f.write(b"after the hole" * 1000)
EOF
# compressed folder (LZNT1): flag the folder, files written after inherit it
setfattr -h -v 0x00000810 -n system.ntfs_attrib_be m/Compressed
python3 -c "import sys; sys.stdout.write('compressible line of text\n'*20000)" > m/Compressed/text.txt
seed 9 200000 > m/Compressed/random.bin
( python3 -c "import sys; sys.stdout.write('a'*70000)"; seed 10 70000 ) > m/Compressed/mixed.bin
python3 - <<'EOF'
with open("m/Compressed/sparse.bin", "wb") as f:
    f.write(b"start" * 1000); f.seek(1024 * 1024); f.write(b"end" * 1000)
EOF
# alternate data streams
printf 'main' > m/Users/alice/Documents/ads.txt
printf '[ZoneTransfer]\r\nZoneId=3\r\n' > m/Users/alice/Documents/ads.txt:Zone.Identifier
seed 11 50000 > m/Users/alice/Documents/ads.txt:big
# hard link
ln m/Users/alice/Documents/tiny.txt m/Users/alice/tiny-link.txt
# 300 files in one folder, 40 deleted afterwards
for i in $(seq 1 300); do printf "file $i" > m/Windows/System32/winevt/Logs/f$i.txt; done
for i in $(seq 1 40); do rm m/Windows/System32/winevt/Logs/f$i.txt; done
sync
fusermount -u m
trap - EXIT
rmdir m
# GPT disk: partition 1 empty (4 MiB at 1 MiB), partition 2 the volume (at 8 MiB)
truncate -s $((8*1024*1024 + 96*1024*1024 + 1024*1024)) disk.raw
sfdisk -q disk.raw <<EOF
label: gpt
start=2048, size=8192, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B
start=16384, size=196608, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
EOF
dd if=volume.raw of=disk.raw bs=1M seek=8 conv=notrunc status=none
echo "volume.raw $(sha256sum volume.raw | cut -d' ' -f1)"
echo "disk.raw   $(sha256sum disk.raw | cut -d' ' -f1)"
