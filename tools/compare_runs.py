"""Check that two WLP output directories hold the same results (test tooling only).

usage: python -I tools/compare_runs.py <output-dir-a> <output-dir-b>

timeline.jsonl, errors.jsonl, report.md and every pivot file the manifest
lists (pivots/<name>.jsonl) must be byte-identical, and
manifest.json must be equal once its documented run metadata ("run": start and
finish time, worker count, arguments, working directory, host) is removed. Used
to compare runs on different operating systems, binaries and settings.
Exit status 1 on any difference.
"""
import hashlib
import json
import os
import sys


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main():
    a, b = sys.argv[1:3]
    bad = []
    ma = json.load(open(os.path.join(a, "manifest.json"), encoding="utf-8"))
    mb = json.load(open(os.path.join(b, "manifest.json"), encoding="utf-8"))
    names = ["timeline.jsonl", "errors.jsonl", "report.md"]
    for m in (ma, mb):
        for p in (m.get("pivots") or {}).get("pivots", {}).values():
            if p["file"] not in names:
                names.append(p["file"])
    for name in names:
        pa, pb = os.path.join(a, *name.split("/")), os.path.join(b, *name.split("/"))
        if not (os.path.isfile(pa) and os.path.isfile(pb)):
            print("%-30s MISSING in %s" % (name, a if not os.path.isfile(pa) else b))
            bad.append(name)
            continue
        da, db = digest(pa), digest(pb)
        print("%-30s %s %s" % (name, da[:16], "same" if da == db else "DIFFERENT " + db[:16]))
        if da != db:
            bad.append(name)
    ma.pop("run", None)
    mb.pop("run", None)
    same = ma == mb
    print("%-30s %s" % ("manifest.json", "same (run metadata excluded)" if same else "DIFFERENT"))
    if not same:
        bad.append("manifest.json")
        for k in sorted(set(ma) | set(mb)):
            if ma.get(k) != mb.get(k):
                print("  differs:", k)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
