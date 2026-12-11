"""Check every file of a WLP run on a disk image against The Sleuth Kit and libvshadow (test tooling only).

usage: python -I tools/disk-image/tsk_check.py <wlp-output-dir> <raw-media>

<wlp-output-dir> is a run with --image-files all; <raw-media> is the image's
media as one raw file (the image itself if it is raw, otherwise as qemu-img
convert or ewfexport wrote it). For every volume the manifest lists, the
Sleuth Kit's `fls -r -p` lists its allocated files and data streams and
`icat` reads each one; for every shadow copy, libvshadow (pyvshadow) writes
the volume as that snapshot recorded it to a temporary file first. WLP's own
readers are not used.

Every file must be listed by both with the same SHA-256, except these known
differences, which are each checked and counted rather than skipped:
  hard_link      TSK lists every name of a file with several hard links,
                 sootmark-disk lists one; the name TSK has and WLP has not
                 must have the same inode as a name WLP has.
  badclus_bad    $BadClus:$Bad is a sparse stream as large as the volume:
                 TSK's icat reads 0 bytes of it, WLP reads its full size,
                 which must be all zeros (Plaso's image_export also reads
                 the full size).
Exit status 1 on any other difference.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile


def fls(img, offset_sectors):
    out = {}
    raw = subprocess.run(["fls", "-r", "-p", "-o", str(offset_sectors), img],
                         check=True, capture_output=True).stdout
    for line in raw.decode("utf-8", "surrogateescape").splitlines():
        m = re.match(r"(\S)/(\S) (\*?) ?([0-9-]+)(?:\(realloc\))?:\t(.*)$", line)
        if not m or m.group(3) == "*" or m.group(1) in ("d", "v", "V"):
            continue
        if m.group(5).endswith("(Volume Label Entry)"):
            continue  # TSK shows a FAT volume label as an entry; it is not a file
        if re.match(r"\d+-(144|160)-", m.group(4)):
            continue  # a named index ($INDEX_ROOT / $INDEX_ALLOCATION, as $ObjId:$O), not data
        out[m.group(5)] = m.group(4)
    return out


def icat_sha(img, offset_sectors, inode):
    p = subprocess.Popen(["icat", "-o", str(offset_sectors), img, inode], stdout=subprocess.PIPE)
    h = hashlib.sha256()
    n = 0
    for block in iter(lambda: p.stdout.read(1 << 20), b""):
        h.update(block)
        n += len(block)
    p.wait()
    return h.hexdigest(), n


def zeros_sha(n):
    h = hashlib.sha256()
    block = bytes(1 << 20)
    while n > 0:
        k = min(n, len(block))
        h.update(block[:k])
        n -= k
    return h.hexdigest()


def main():
    out_dir, media = sys.argv[1:3]
    m = json.load(open(os.path.join(out_dir, "manifest.json"), encoding="utf-8"))
    if m["input"]["kind"] != "disk_image" or "all" not in m["input"]["selection"]:
        print("needs a run on a disk image with --image-files all")
        return 1
    wlp = {}
    for f in m["files"]:
        wlp[f["relative_path"]] = (f["sha256"], f["size"])
    bad = 0
    counts = {"same": 0, "hard_link": 0, "badclus_bad": 0}
    tmp = tempfile.mkdtemp()
    for v in m["input"]["volumes"]:
        if v.get("file_system") not in ("ntfs", "fat", "exfat"):
            print("volume %s: %s, not read by WLP" % (v["label"], v.get("file_system")))
            continue
        views = [(v["label"], media, v["offset"] // 512)]
        if v.get("snapshots"):
            import pyvshadow
            src = open(media, "rb")
            src.seek(v["offset"])
            part = os.path.join(tmp, "part.raw")
            with open(part, "wb") as w:  # the partition on its own, for libvshadow
                left = v["length"]
                while left > 0:
                    b = src.read(min(left, 1 << 20))
                    if not b:
                        break
                    w.write(b)
                    left -= len(b)
            vs = pyvshadow.volume()
            vs.open(part)
            for sn in v["snapshots"]:
                store = vs.get_store(sn["number"] - 1)
                path = os.path.join(tmp, sn["label"] + ".raw")
                with open(path, "wb") as w:
                    pos, size = 0, store.get_size()
                    while pos < size:
                        b = store.read_buffer_at_offset(min(1 << 20, size - pos), pos)
                        w.write(b)
                        pos += len(b)
                views.append((sn["label"], path, 0))
        for label, img, off in views:
            tsk = fls(img, off)
            inode_of = {p: i.split("-")[0] for p, i in tsk.items()}
            mine = {r[len(label) + 1:]: x for r, x in wlp.items() if r.split("/", 1)[0] == label}
            wlp_inodes = {inode_of.get(p) for p in mine}
            for p, inode in sorted(tsk.items()):
                rel = label + "/" + p
                if p not in mine:
                    if inode_of[p] in wlp_inodes:
                        print("hard link %s (inode %s, listed by WLP under another name)" % (rel, inode_of[p]))
                        counts["hard_link"] += 1
                        continue
                    print("ONLY TSK  %s (%s)" % (rel, inode))
                    bad += 1
                    continue
                sha, n = icat_sha(img, off, inode)
                ws, wn = mine[p]
                if sha == ws and n == wn:
                    counts["same"] += 1
                elif p == "$BadClus:$Bad" and n == 0 and ws == zeros_sha(wn):
                    counts["badclus_bad"] += 1
                else:
                    print("DIFFERENT %s: TSK %d bytes %s, WLP %d bytes %s" % (rel, n, sha[:16], wn, ws[:16]))
                    bad += 1
            for p in sorted(set(mine) - set(tsk)):
                print("ONLY WLP  %s/%s" % (label, p))
                bad += 1
            print("%-12s TSK %d files, WLP %d files" % (label, len(tsk), len(mine)))
    for f in os.listdir(tmp):
        os.remove(os.path.join(tmp, f))
    os.rmdir(tmp)
    print("same SHA-256: %(same)d; known differences: hard link names %(hard_link)d, $BadClus:$Bad %(badclus_bad)d" % counts)
    print("tsk_check:", "FAILED, %d difference(s)" % bad if bad else "passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
