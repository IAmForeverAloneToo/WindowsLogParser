"""Check a WLP run on the VHDX tools/disk-image/windows-vhdx.ps1 made against what Windows recorded (test tooling only).

usage: python -I tools/disk-image/windows_check.py <wlp-output-dir> <work-dir>

<work-dir> holds before.json, after.json, shadow.json and usn.csv from
windows-vhdx.ps1; <wlp-output-dir> is `wlp timeline <work-dir>/win.vhdx`
with the default selection. Windows is the reference here:

  - the image has one NTFS volume, p1, with exactly one shadow copy, p1-vss1,
    whose shadow copy ID is the ID Win32_ShadowCopy gave and whose creation
    time is within 60 seconds of its InstallDate
  - every file WLP read from p1-vss1 has the SHA-256 Get-FileHash gave before
    the snapshot (before.json), every file it read from p1 the SHA-256 after
    the changes (after.json), and the files are exactly those of each list
    (plus the volume's $MFT and $Extend/$UsnJrnl:$J): the deleted Prefetch
    file is in the snapshot only, the new one in the live volume only, and
    the firewall log differs between them
  - every update sequence number fsutil usn readjournal printed is a USN
    record WLP read from the live $J, and any record WLP has beyond them is
    later than the last one fsutil printed; every record in the snapshot's
    $J is also in the live $J, with the same reasons and file name
Exit status 1 on any difference.
"""
import csv
import datetime
import json
import os
import sys


def load(work, name):
    with open(os.path.join(work, name), encoding="utf-8-sig") as f:
        return json.load(f)


def iso(s):
    s = s.rstrip("Z")
    if "." in s:
        a, b = s.split(".")
        s = a + "." + (b + "000000")[:6]
    return datetime.datetime.fromisoformat(s)


def main():
    out, work = sys.argv[1:3]
    bad = []
    m = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    vols = m["input"]["volumes"]
    readable = [v for v in vols if v.get("file_system") == "ntfs"]
    if len(readable) != 1 or readable[0]["label"] != "p1":
        bad.append("expected one NTFS volume p1, got %s" % [(v["label"], v.get("file_system")) for v in vols])
        print("\n".join(bad))
        return 1
    v = readable[0]
    shadow = load(work, "shadow.json")
    snaps = v.get("snapshots") or []
    if len(snaps) != 1:
        bad.append("expected 1 shadow copy, WLP found %d" % len(snaps))
    else:
        s = snaps[0]
        want_id = shadow["id"].strip("{}").lower()
        got_id = (s.get("shadow_copy_id") or "").lower()
        print("shadow copy ID: Windows %s, WLP %s" % (want_id, got_id))
        if got_id != want_id:
            bad.append("shadow copy ID differs")
        dt = abs((iso(s["created_utc"]) - iso(shadow["created_utc"])).total_seconds())
        print("created: Windows %s, WLP %s (%.3f s apart)" % (shadow["created_utc"], s["created_utc"], dt))
        if dt > 60:
            bad.append("shadow copy creation time differs by %.0f s" % dt)
        if s["label"] != "p1-vss1" or s["evidence_instance"] != m["evidence_instance"] + "@p1-vss1":
            bad.append("snapshot label or evidence instance: %s %s" % (s["label"], s["evidence_instance"]))
    files = {f["relative_path"]: f for f in m["files"]}
    own = {"$MFT", "$Extend/$UsnJrnl:$J"}
    for label, ref_name in (("p1-vss1", "before.json"), ("p1", "after.json")):
        ref = load(work, ref_name)
        got = {r.split("/", 1)[1]: f for r, f in files.items() if r.split("/", 1)[0] == label}
        for p in own:
            if p not in got:
                bad.append("%s/%s not read" % (label, p))
        same = 0
        for p, h in ref.items():
            f = got.get(p)
            if f is None:
                bad.append("%s/%s: on the volume (Windows) but not read by WLP" % (label, p))
            elif f["sha256"] != h:
                bad.append("%s/%s: Windows %s, WLP %s" % (label, p, h[:16], f["sha256"][:16]))
            else:
                same += 1
        for p in sorted(set(got) - set(ref) - own):
            bad.append("%s/%s: read by WLP but not in %s" % (label, p, ref_name))
        print("%-8s %d of %d files with Windows' SHA-256" % (label, same, len(ref)))
        if label == "p1" and got.get("Windows/Prefetch/CMD.EXE-4A81B364.pf"):
            bad.append("the deleted Prefetch file is in the live volume")
    b, a = load(work, "before.json"), load(work, "after.json")
    k = "Windows/System32/LogFiles/Firewall/pfirewall.log"
    if b.get(k) == a.get(k) or "Windows/Prefetch/COPY.EXE-12345678.pf" in b or "Windows/Prefetch/CMD.EXE-4A81B364.pf" in a:
        bad.append("windows-vhdx.ps1 did not make the expected changes")

    # USN records
    usn = {"p1": {}, "p1-vss1": {}}
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            if "usn" not in e:
                continue
            label = e["source"]["relative_path"].split("/", 1)[0]
            u = e["usn"]
            usn[label][u["usn"]] = (tuple(u["reasons"]), u.get("file_name"))
    with open(os.path.join(work, "usn.csv"), encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    # the header row is the first one with a "Usn" column
    at = next(i for i, r in enumerate(rows) if "usn" in [c.strip().lower() for c in r])
    col = [c.strip().lower() for c in rows[at]].index("usn")
    win = []
    for r in rows[at + 1:]:
        if len(r) > col and r[col].strip():
            v = r[col].strip()
            win.append(int(v, 16) if v.lower().startswith("0x") else int(v))
    missing = [x for x in win if x not in usn["p1"]]
    later = [x for x in usn["p1"] if x not in set(win)]
    print("USN: fsutil printed %d records, WLP read %d from p1 and %d from p1-vss1" % (len(win), len(usn["p1"]), len(usn["p1-vss1"])))
    if not win:
        bad.append("fsutil printed no USN records")
    if missing:
        bad.append("%d USN record(s) fsutil printed are not in WLP's p1 $J, first %s" % (len(missing), missing[:5]))
    if win and any(x < max(win) for x in later):
        bad.append("WLP has USN records fsutil did not print, before its last one: %s" % sorted(x for x in later if x < max(win))[:5])
    if not usn["p1-vss1"]:
        bad.append("no USN records read from the snapshot's $J")
    for x, rec in usn["p1-vss1"].items():
        if usn["p1"].get(x) != rec:
            bad.append("snapshot USN %d differs from the live journal's: %s vs %s" % (x, rec, usn["p1"].get(x)))
            break
    print("\n".join(bad) if bad else "windows_check: passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
