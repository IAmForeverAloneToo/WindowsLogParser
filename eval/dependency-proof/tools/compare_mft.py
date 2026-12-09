#!/usr/bin/env python3
"""Compare canonical MFT dumps (Go vs Rust), and optionally against synthetic
truth and TSK istat on the source image.
usage: compare_mft.py go.jsonl rs.jsonl [truth.json image]"""
import sys, json, subprocess, re, collections, datetime

def load(p):
    return {r["entry"]: r for r in map(json.loads, open(p, encoding="utf-8"))}

def canon(r):
    if "error" in r:
        return {"error": True}
    NS = {"DOS+Win32": "Win32AndDos", "Win32": "Win32", "DOS": "DOS", "POSIX": "POSIX"}
    fn = sorted(json.dumps({k: (NS.get(v, v) if k == "ns" else v) for k, v in f.items()}, sort_keys=True) for f in r["fn"])
    si = sorted(json.dumps({k: s[k] for k in ("C", "M", "E", "A")}, sort_keys=True) for s in r["si"])
    data = sorted(json.dumps(d, sort_keys=True) for d in r["data"])
    return {"seq": r["seq"], "in_use": r["in_use"], "is_dir": r["is_dir"], "base_ref": r["base_ref"],
            "base_seq": r["base_seq"], "link_count": r["link_count"], "lsn": r["lsn"],
            "si": si, "si_flags": sorted(r["si_flags"]), "fn": fn, "data": data,
            "attr_types": sorted(r["attr_types"])}

go, rs = load(sys.argv[1]), load(sys.argv[2])
diffs = collections.Counter(); examples = {}
for e in sorted(set(go) | set(rs)):
    if e not in go or e not in rs:
        diffs["missing_in_" + ("go" if e not in go else "rs")] += 1; continue
    g, r = canon(go[e]), canon(rs[e])
    if g.get("error") or r.get("error"):
        if g.get("error") != r.get("error"):
            k = "error_only_in_" + ("go" if g.get("error") else "rs")
            diffs[k] += 1; examples.setdefault(k, (e, go[e].get("error"), rs[e].get("error")))
        else:
            diffs["error_both"] += 1
        continue
    for k in g:
        if g[k] != r[k]:
            diffs["field:" + k] += 1
            examples.setdefault("field:" + k, (e, g[k], r[k]))
print("records go=%d rs=%d" % (len(go), len(rs)))
print("errors go=%d rs=%d" % (sum("error" in v for v in go.values()), sum("error" in v for v in rs.values())))
print("go-vs-rs differences:", dict(diffs) or "none")
for k, v in examples.items():
    print("  e.g.", k, json.dumps(v)[:600])

if len(sys.argv) > 4:
    truth = json.load(open(sys.argv[3], encoding="utf-8")); img = sys.argv[4]
    def path_of(dump, e, depth=0):
        r = dump[e]
        if e == 5 or depth > 64: return ""
        names = [f for f in r["fn"] if f["ns"] != "DOS"]
        f = names[0]
        parent = path_of(dump, f["parent"], depth + 1)
        return (parent + "/" if parent else "") + f["name"]
    for label, dump in (("go", go), ("rs", rs)):
        bad = []
        for t in truth["files"]:
            r = dump[t["inode"]]
            if "error" in r: bad.append((t["path"], "error")); continue
            if t["path"] != "Links/target.txt":
                p = path_of(dump, t["inode"])
                if p != t["path"]: bad.append((t["path"], "path", p))
            si = r["si"][0]
            if "raw_filetime" in t:
                exp = t["raw_filetime"]
                for k in "CMA":
                    if si[k] != exp: bad.append((t["path"], "si_" + k, si[k], si[k + "S"], "expected", exp))
            else:
                for k, n in (("C", "si_created"), ("M", "si_modified"), ("A", "si_accessed")):
                    if si[k + "S"] != t[n]: bad.append((t["path"], n, si[k + "S"], t[n]))
            if not t["is_dir"]:
                un = [d for d in r["data"] if d["name"] == "" and d["vcn_start"] == 0]
                if not un or un[0]["size"] != t["size"]: bad.append((t["path"], "size", un, t["size"]))
        tgt = [t for t in truth["files"] if t["path"] == "Links/target.txt"][0]
        nlinks = len([f for f in dump[tgt["inode"]]["fn"] if f["ns"] != "DOS"])
        if nlinks != 121: bad.append(("Links/target.txt", "names", nlinks, 121))
        ads = [d["name"] for d in dump[[t for t in truth["files"] if t["path"].endswith("with_ads.txt")][0]["inode"]]["data"] if d["name"]]
        if ads != ["Zone.Identifier"]: bad.append(("with_ads.txt", "ads", ads))
        deleted = [r for r in dump.values() if "error" not in r and not r["in_use"] and any(f["name"] == "deleted_me.txt" for f in r["fn"])]
        if len(deleted) != 1: bad.append(("deleted_me.txt", "deleted record found", len(deleted)))
        print("%s vs synthetic truth (%d files + links/ads/deleted checks): %d mismatches" % (label, len(truth["files"]), len(bad)))
        for b in bad[:12]: print("   ", json.dumps(b, ensure_ascii=False)[:300])

    # Independent reference: TSK istat for every in-use, non-error record.
    def istat(e):
        out = subprocess.run(["istat", "-z", "UTC", img, str(e)], capture_output=True, text=True, errors="replace").stdout
        sec = out.split("$FILE_NAME Attribute Values:")[0]
        si = re.findall(r"(Created|File Modified|MFT Modified|Accessed):\s+(\S+ \S+)", sec)
        names = re.findall(r"^Name: (.*)$", out, re.M)
        parents = re.findall(r"^Parent MFT Entry: (\d+)", out, re.M)
        return dict(si), names, [int(x) for x in parents]
    def fmt9(raw):
        if raw <= 0: return None
        secs, t = divmod(raw, 10_000_000)
        try: d = datetime.datetime(1601, 1, 1) + datetime.timedelta(seconds=secs)
        except OverflowError: return None
        return d.strftime("%Y-%m-%d %H:%M:%S") + ".%07d00" % t
    mism = collections.Counter(); ex = {}; n = 0
    skipped = 0
    for e, r in sorted(rs.items()):
        if "error" in r or not r["in_use"] or r["base_ref"] != 0: continue
        n += 1
        si, names, parents = istat(e)
        for k, lab in (("C", "Created"), ("M", "File Modified"), ("E", "MFT Modified"), ("A", "Accessed")):
            exp = fmt9(r["si"][0][k]) if r["si"] else None
            if exp is None or not (116444736000000000 < r["si"][0][k] < 2650466808000000000):
                skipped += 1; continue   # TSK renders 0, the Unix epoch and out-of-range FILETIMEs as placeholders (0 -> 2076-11-29, 1970 -> 0000-00-00)
            if si.get(lab) != exp:
                mism["si_" + k] += 1; ex.setdefault("si_" + k, (e, si.get(lab), exp))
        if sorted(names) != sorted(f["name"] for f in r["fn"]):
            mism["fn_names"] += 1; ex.setdefault("fn_names", (e, names[:3], [f["name"] for f in r["fn"]][:3], len(names), len(r["fn"])))
        if sorted(parents) != sorted(f["parent"] for f in r["fn"]):
            mism["fn_parent"] += 1; ex.setdefault("fn_parent", (e, parents[:3]))
    print("TSK istat reference: %d in-use base records compared against rs dump; %d zero/out-of-range SI values not compared; mismatches: %s" % (n, skipped, dict(mism) or "none"))
    for k, v in ex.items(): print("   e.g.", k, json.dumps(v, ensure_ascii=False)[:300])
