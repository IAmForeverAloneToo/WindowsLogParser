"""Check that two WLP output directories hold the same results (test tooling only).

usage: python -I tools/compare_runs.py [--input-may-differ] <output-dir-a> <output-dir-b>

timeline.jsonl, errors.jsonl, report.md, every pivot file the manifest
lists (pivots/<name>.jsonl), the exports timeline.l2t.csv and
timeline.body, and the Sigma files sigma/hits.jsonl and sigma/rules.jsonl
when either run wrote them must be byte-identical (a file only
one run has is a difference), and
manifest.json must be equal once its documented run metadata ("run": start and
finish time, worker count, arguments, working directory, host) is removed. Used
to compare runs on different operating systems, binaries and settings.
--input-may-differ also removes the manifest's "input" object, which
describes the input itself (a directory, or a ZIP archive with its hash and
member counts): use it to compare a run on a ZIP with a run on the directory
the ZIP extracts to. It also leaves out report.md's "Disk image" section,
which only a run on a disk image writes, so a run on an image can be compared
with a run on the files copied out of it (tools/disk-image/reference_tree.py),
and its "Collection" section, which only a run on a pounce collection writes,
so that run can be compared with one on the folder the collection unpacks to.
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


def report_digest(path):
    """SHA-256 of report.md without its "## Disk image" and "## Collection"
    sections (each describes the input, not what was found in it)."""
    text = open(path, "rb").read()
    for heading in (b"\n## Disk image\n", b"\n## Collection\n"):
        start = text.find(heading)
        if start >= 0:
            end = text.find(b"\n## ", start + 1)
            text = text[: start + 1] + (text[end + 1 :] if end >= 0 else b"")
    return hashlib.sha256(text).hexdigest()


def main():
    args = sys.argv[1:]
    input_may_differ = "--input-may-differ" in args
    a, b = [x for x in args if x != "--input-may-differ"][:2]
    bad = []
    ma = json.load(open(os.path.join(a, "manifest.json"), encoding="utf-8"))
    mb = json.load(open(os.path.join(b, "manifest.json"), encoding="utf-8"))
    names = ["timeline.jsonl", "errors.jsonl", "report.md"]
    for m in (ma, mb):
        for p in (m.get("pivots") or {}).get("pivots", {}).values():
            if p["file"] not in names:
                names.append(p["file"])
    for name in ("timeline.l2t.csv", "timeline.body", "sigma/hits.jsonl", "sigma/rules.jsonl"):
        if os.path.exists(os.path.join(a, name)) or os.path.exists(os.path.join(b, name)):
            names.append(name)
    for name in names:
        pa, pb = os.path.join(a, *name.split("/")), os.path.join(b, *name.split("/"))
        if not (os.path.isfile(pa) and os.path.isfile(pb)):
            print("%-30s MISSING in %s" % (name, a if not os.path.isfile(pa) else b))
            bad.append(name)
            continue
        if name == "report.md" and input_may_differ:
            da, db = report_digest(pa), report_digest(pb)
        else:
            da, db = digest(pa), digest(pb)
        print("%-30s %s %s" % (name, da[:16], "same" if da == db else "DIFFERENT " + db[:16]))
        if da != db:
            bad.append(name)
    ma.pop("run", None)
    mb.pop("run", None)
    if input_may_differ:
        ma.pop("input", None)
        mb.pop("input", None)
        for m in (ma, mb):  # report.md was compared above without its Disk image section
            (m.get("outputs") or {}).pop("report.md", None)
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
