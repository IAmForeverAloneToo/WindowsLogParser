#!/usr/bin/env python3
"""Compare a canonical MFT dump against fiwalk DFXML ground truth (TSK-based).
usage: compare_dfxml.py dump.jsonl dfxml.xml"""
import sys, json, re
dump = {r["entry"]: r for r in map(json.loads, open(sys.argv[1], encoding="utf-8"))}
xml = open(sys.argv[2], encoding="latin-1").read()
def path_of(e, d=0):
    if e == 5 or d > 64: return ""
    f = [x for x in dump[e]["fn"] if x["ns"] != "DOS"][0]
    p = path_of(f["parent"], d + 1)
    return (p + "/" if p else "") + f["name"]
U = 116444736000000000
n = bad = 0
for fo in re.findall(r"<fileobject>(.*?)</fileobject>", xml, re.S):
    g = lambda t: (re.search("<%s>(.*?)</%s>" % (t, t), fo) or [None, None])[1]
    ino = int(g("inode")); n += 1
    r = dump.get(ino)
    probs = []
    if r is None or "error" in r: probs.append("no record")
    else:
        if path_of(ino) != g("filename"): probs.append(("path", path_of(ino), g("filename")))
        si = r["si"][0]
        for k, t in (("M", "mtime"), ("E", "ctime"), ("A", "atime"), ("C", "crtime")):
            if g(t) is not None and (si[k] - U) // 10_000_000 != int(g(t)):
                probs.append((t, (si[k] - U) // 10_000_000, g(t)))
        un = [x for x in r["data"] if x["name"] == "" and x["vcn_start"] == 0]
        if g("filesize") and (not un or un[0]["size"] != int(g("filesize"))): probs.append(("size", un[:1], g("filesize")))
        if g("nlink") and r["link_count"] != int(g("nlink")): probs.append(("nlink", r["link_count"], g("nlink")))
    if probs:
        bad += 1; print("  inode", ino, g("filename"), probs)
print("DFXML objects compared: %d, with mismatches: %d" % (n, bad))
