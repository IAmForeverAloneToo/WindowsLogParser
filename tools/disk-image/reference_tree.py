"""Copy named files out of a raw disk image with The Sleuth Kit (test tooling only).

usage: python -I tools/disk-image/reference_tree.py <disk.raw> <out-dir> <list-file>

<list-file> holds one path per line in WLP's image naming: p<N>/<path in the
volume> for partition N (the Nth partition mmls lists, counting from 1), or
volume/<path> for a disk without a partition table; an alternate data stream
is <path>:<stream>, as in p2/$Extend/$UsnJrnl:$J. Each file is read with
`icat` from the inode `fls -r -p` gives for that path (allocated entries
only) and written to <out-dir>/<the same path>, so a WLP run on <out-dir> sees
the relative paths a WLP run on the image does. WLP's own image reader is not
used at any point; that is the point.

Exit status 1 if any listed path is missing from the image.
"""
import os
import re
import subprocess
import sys


def run(*args):
    return subprocess.run(args, check=True, capture_output=True).stdout


def partitions(disk):
    """Start sector of each partition, in mmls order (p1, p2, ...)."""
    starts = []
    try:
        out = run("mmls", disk).decode()
    except subprocess.CalledProcessError:
        return None  # no partition table
    for line in out.splitlines():
        m = re.match(r"\s*\d+:\s+(\d+)\s+(\d+)\s+\d+\s+\d+", line)
        if m:  # a partition slot ("000", "001", ...), not Meta or unallocated
            starts.append(int(m.group(2)))
    return starts


def listing(disk, offset):
    """Path -> inode address for every allocated file and stream."""
    out = {}
    raw = run("fls", "-r", "-p", "-o", str(offset), disk)
    for line in raw.decode("utf-8", "surrogateescape").splitlines():
        m = re.match(r"(\S)/(\S) (\*?) ?([0-9-]+)(?:\(realloc\))?:\t(.*)$", line)
        if not m or m.group(3) == "*" or m.group(1) == "d":
            continue
        out[m.group(5)] = m.group(4)
    return out


def main():
    disk, dest, lst = sys.argv[1:4]
    wanted = [l.rstrip("\n") for l in open(lst, encoding="utf-8") if l.strip()]
    starts = partitions(disk)
    cache = {}
    missing = 0
    for rel in wanted:
        top, path = rel.split("/", 1)
        if top == "volume":
            offset = 0
        else:
            n = int(top[1:])
            offset = starts[n - 1]
        if offset not in cache:
            cache[offset] = listing(disk, offset)
        inode = cache[offset].get(path)
        if inode is None:
            print("MISSING", rel)
            missing += 1
            continue
        out = os.path.join(dest, *rel.split("/"))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "wb") as f:
            subprocess.run(["icat", "-o", str(offset), disk, inode], check=True, stdout=f)
        print("%-12s %s" % (inode, rel))
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
