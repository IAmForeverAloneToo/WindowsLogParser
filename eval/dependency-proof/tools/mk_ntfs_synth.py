#!/usr/bin/env python3
"""Build a synthetic NTFS volume with known content via ntfs-3g (FUSE), then
write ground truth JSON. Usage: mk_ntfs_synth.py <workdir>"""
import os, sys, json, struct, subprocess, datetime, hashlib

work = sys.argv[1]
img = os.path.join(work, "synth-ntfs.img")
mnt = os.path.join(work, "mnt")
EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)

def ft(s, extra100ns=0):
    """ISO8601 UTC seconds + extra 100ns ticks -> FILETIME int."""
    d = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    return int((d - EPOCH).total_seconds()) * 10_000_000 + extra100ns

def ft_iso(v):
    secs, ticks = divmod(v, 10_000_000)
    d = EPOCH + datetime.timedelta(seconds=secs)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % ticks

def run(*a):
    subprocess.run(a, check=True)

os.makedirs(mnt, exist_ok=True)
if os.path.exists(img):
    os.remove(img)
run("truncate", "-s", "64M", img)
# Fixed volume serial so the image is reproducible in layout (times in $FN still vary).
run("mkntfs", "-q", "-F", "-f", "-L", "WLPSYNTH", "-c", "4096", "-s", "512",
    "-p", "0", "-H", "0", "-S", "0", "-T", "-U", img)
run("ntfs-3g", img, mnt, "-o", "noatime,streams_interface=xattr")

truth = {"files": [], "deleted": [], "notes": ["$SI MFT-modified is set by ntfs-3g to wall-clock time when times are written; not controlled (null)", "raw_filetime entries: all of created/modified/accessed = that value; MFT-modified uncontrolled"]}
def P(rel): return os.path.join(mnt, rel)

def set_times(rel, c, m, a, e):
    os.setxattr(P(rel), "system.ntfs_times", struct.pack("<4Q", c, m, a, e))

dirs = ["Users", "Users/alice", "Users/alice/Documents", "Users/alice/AppData",
        "Big", "Unicode", "Links"]
for d in dirs:
    os.makedirs(P(d), exist_ok=True)

files = {}
def wfile(rel, data):
    with open(P(rel), "wb") as f:
        f.write(data)
    files[rel] = data

wfile("Users/alice/Documents/resident.txt", b"hello resident\n")
wfile("Users/alice/Documents/nonresident.bin", bytes((i * 7) % 251 for i in range(1_048_576)))
wfile("Users/alice/AppData/run.ps1", b"Write-Host 'synthetic'\r\n" * 50)
wfile("Unicode/résumé_日本語_\U0001F600.txt", "unicode payload".encode())
long_name = "L" * 200 + ".txt"
wfile("Unicode/" + long_name, b"long name")
# fragmented file: interleave appends to two files
with open(P("Big/fragA.bin"), "wb") as fa, open(P("Big/fragB.bin"), "wb") as fb:
    for i in range(64):
        fa.write(bytes([i]) * 8192); fa.flush(); os.fsync(fa.fileno())
        fb.write(bytes([255 - i]) * 8192); fb.flush(); os.fsync(fb.fileno())
files["Big/fragA.bin"] = b"".join(bytes([i]) * 8192 for i in range(64))
files["Big/fragB.bin"] = b"".join(bytes([255 - i]) * 8192 for i in range(64))
# sparse file
with open(P("Big/sparse.bin"), "wb") as f:
    f.seek(8 * 1024 * 1024); f.write(b"end")
files["Big/sparse.bin"] = b"\0" * (8 * 1024 * 1024) + b"end"
# ADS
wfile("Users/alice/Documents/with_ads.txt", b"main stream")
os.setxattr(P("Users/alice/Documents/with_ads.txt"), "user.Zone.Identifier",
            b"[ZoneTransfer]\r\nZoneId=3\r\n")
truth["notes"].append("with_ads.txt has ADS 'Zone.Identifier' (26 bytes)")
# hard links -> multiple $FILE_NAME, and enough to force an $ATTRIBUTE_LIST
wfile("Links/target.txt", b"linked")
for i in range(120):
    os.link(P("Links/target.txt"), P("Links/link_%03d.txt" % i))
truth["notes"].append("Links/target.txt has 121 names (should need $ATTRIBUTE_LIST)")
# directory with many entries -> $INDEX_ALLOCATION
os.makedirs(P("Big/many"))
for i in range(300):
    wfile("Big/many/f%04d.dat" % i, str(i).encode())
# deleted file
wfile("Users/alice/Documents/deleted_me.txt", b"I will be deleted" * 100)
os.remove(P("Users/alice/Documents/deleted_me.txt"))
del files["Users/alice/Documents/deleted_me.txt"]
truth["deleted"].append("Users/alice/Documents/deleted_me.txt")

# Deterministic $STANDARD_INFORMATION times with sub-second 100ns precision.
base = ft("2024-03-15T10:20:30Z")
allpaths = sorted(files) + sorted(dirs, key=lambda d: -d.count("/"))
for idx, rel in enumerate(allpaths):
    c = base + idx * 36_000_000_000 + 1234567      # +1h steps, .1234567
    m = c + 600_000_000 + 1                         # +60s +100ns
    a = c + 1_200_000_000 + 9_999_999               # +120.9999999s
    e = c + 1_800_000_000 + 5                        # +180s +500ns
    set_times(rel, c, m, a, e)
    st = os.lstat(P(rel))
    entry = {"path": rel, "is_dir": rel in dirs, "inode": st.st_ino,
             "si_created": ft_iso(c), "si_modified": ft_iso(m),
             "si_accessed": ft_iso(a), "si_mft_modified": None}
    if rel in files:
        entry["size"] = len(files[rel])
        entry["sha256"] = hashlib.sha256(files[rel]).hexdigest()
    truth["files"].append(entry)

# Edge-case timestamps: missing (0), pre-Unix-epoch, beyond int64-nanosecond range, max.
os.makedirs(P("Times"))
edge = {"Times/zero.txt": 0,
        "Times/pre1970.txt": ft("1950-06-01T00:00:00Z", 1),
        "Times/y2500.txt": ft("2500-01-01T00:00:00Z", 3),
        "Times/max_int64.txt": 0x7FFFFFFFFFFFFFFF}
for rel, v in edge.items():
    wfile(rel, b"t")
for rel, v in edge.items():
    set_times(rel, v, v, v, v)
    st = os.lstat(P(rel))
    truth["files"].append({"path": rel, "is_dir": False, "inode": st.st_ino, "raw_filetime": v,
                           "size": 1, "sha256": hashlib.sha256(b"t").hexdigest()})
set_times("Times", base, base, base, base)
truth["files"].append({"path": "Times", "is_dir": True, "inode": os.lstat(P("Times")).st_ino,
                       "raw_filetime": base})

run("sync")
run("umount", mnt)
json.dump(truth, open(os.path.join(work, "synth-truth.json"), "w"), indent=1, ensure_ascii=False)
print("files", len(truth["files"]))
