"""Compare WLP's $MFT events with libfsntfs (pyfsntfs), an independent NTFS
implementation, and with ground truth where a sample has it. Test tooling only:
WLP never runs or links libfsntfs.

usage: python -I tools/mft_check.py <output-dir> <input-dir>
           [--truth REL=synth-truth.json] [--dfxml REL=fiwalk.xml]
           [--expected tests/fixtures/mft-expected-differences.json]

For every file the manifest lists with artifact "mft":
  - every $STANDARD_INFORMATION and $FILE_NAME attribute libfsntfs reads is
    matched to WLP's events for the same file (the base record), on all four
    raw FILETIMEs and, for $FILE_NAME, name, namespace and parent reference;
    attributes on either side without a partner are listed
  - the four times of each WLP attribute are rebuilt from its MACB events,
    and each must be present exactly once
  - each record's sequence number and allocation agree with libfsntfs
  - every event's path and path_status equal a path built here from
    libfsntfs's names and parent references with WLP's documented rules
  - with --truth (the synthetic volume's generator output) and --dfxml (fiwalk
    output for the NPS ntfs1-gen2 image), paths and $SI times equal the truth
Differences are counted by kind; kinds listed in --expected with their exact
counts are reported as explained. Exit status 1 on anything unexplained.
"""
import collections
import json
import os
import re
import struct
import sys

import pyfsntfs

MASK = 0x0000FFFFFFFFFFFF
NS = {0: "POSIX", 1: "Win32", 2: "DOS", 3: "Win32AndDos"}
TIME_POS = {"created": 0, "modified": 1, "entry_modified": 2, "accessed": 3}
ROOT = 5


def rank(ns):
    return {1: 0, 3: 0, 0: 1, 2: 2}.get(ns, 3)


def ref_attrs(entry):
    """Canonical tuples for the $SI and $FN attributes libfsntfs gives an entry."""
    out = []
    for j in range(entry.number_of_attributes):
        a = entry.get_attribute(j)
        t = a.attribute_type
        if t not in (0x10, 0x30):
            continue
        times = (a.get_creation_time_as_integer(), a.get_modification_time_as_integer(),
                 a.get_entry_modification_time_as_integer(), a.get_access_time_as_integer())
        if t == 0x10:
            out.append(("SI",) + times)
        else:
            p = a.parent_file_reference
            out.append(("FN",) + times + (a.name, NS.get(a.name_space, str(a.name_space)), p & MASK, p >> 48))
    return out


def load_reference(path, raw):
    """{record: info} from libfsntfs, plus raw header flags read here."""
    m = pyfsntfs.mft_metadata_file()
    m.open(path)
    recs = {}
    for i in range(m.number_of_file_entries):
        try:
            e = m.get_file_entry(i)
            alloc = e.is_allocated()
            fref = e.file_reference
            base = e.base_record_file_reference
            attrs = ref_attrs(e)
        except (IOError, OSError) as ex:
            recs[i] = {"error": str(ex).splitlines()[0]}
            continue
        flags = struct.unpack_from("<H", raw, i * RS + 0x16)[0] if i * RS + 0x18 <= len(raw) else 0
        recs[i] = {"alloc": alloc, "seq": fref >> 48, "base": base & MASK, "base_seq": base >> 48,
                   "is_dir": bool(flags & 2), "attrs": attrs}
    m.close()
    return recs


RS = 1024


def load_via_donor(raw, donor):
    import tempfile
    d = open(donor, "rb").read()[:RS]
    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "donor.MFT")
        open(p, "wb").write(d + raw)
        recs = load_reference(p, d + raw)
    r = recs[1]
    if "error" not in r:
        r["is_dir"] = bool(struct.unpack_from("<H", raw, 0x16)[0] & 2)
    return {0: r}


def referenced(seq, rec_seq, alloc):
    after = (seq + 1) & 0xFFFF or 1
    return seq == 0 or seq == rec_seq or (not alloc and after == rec_seq)


class Resolver:
    """WLP's documented path rules, rebuilt on libfsntfs data."""

    def __init__(self, recs):
        self.r = recs
        self.names = {}
        for i, rec in recs.items():
            if "error" in rec or rec["base"] != 0:
                continue
            fns = [a for a in rec["attrs"] if a[0] == "FN"]
            best = None
            for a in fns:
                ns = {"POSIX": 0, "Win32": 1, "DOS": 2, "Win32AndDos": 3}[a[6]]
                if best is None or rank(ns) < rank(best[0]):
                    best = (ns, a)
            if best:
                self.names[i] = best[1]

    def dir_path(self, entry, seq):
        chain = []
        cur = (entry, seq)
        while True:
            if len(chain) >= 16384:
                return "<unresolved:%d-%d>" % cur, "too_deep", chain
            if any(c == cur[0] for c, _ in chain):
                return "<unresolved:%d-%d>" % cur, "loop", chain
            rec = self.r.get(cur[0])
            if rec is None or "error" in rec:
                return "<unresolved:%d-%d>" % cur, "parent_unreadable", chain
            if not referenced(cur[1], rec["seq"], rec["alloc"]):
                return "<unresolved:%d-%d>" % cur, "parent_reused", chain
            if not rec["is_dir"]:
                return "<unresolved:%d-%d>" % cur, "parent_not_directory", chain
            if cur[0] == ROOT:
                return "", "resolved", chain
            n = self.names.get(cur[0])
            if n is None:
                return "<unresolved:%d-%d>" % (cur[0], rec["seq"]), "parent_name_unavailable", chain
            chain.append((cur[0], n[5]))
            if n[7] == cur[0]:
                return "<unresolved:%d-%d>" % (n[7], n[8]), "loop", chain
            cur = (n[7], n[8])

    def path(self, parent, pseq, name):
        prefix, status, chain = self.dir_path(parent, pseq)
        for _, nm in reversed(chain):
            prefix += "\\" + nm
        return prefix + "\\" + name, status


def wlp_attrs(events):
    """Rebuild each attribute from its events: {(record, instance, attr): tuple}."""
    groups = collections.defaultdict(list)
    for o in events:
        e = o["event"]
        groups[(e["record"]["entry"], e["attribute_instance"], e["attribute"])].append(o)
    out = {}
    problems = []
    for k, evs in groups.items():
        times = [None] * 4
        for o in evs:
            t = o["time"]
            raw = t["filetime"] if t["status"] == "valid" else int(t["raw"])
            for n in o["event"]["timestamps"]:
                if times[TIME_POS[n]] is not None:
                    problems.append("time %s given twice for %s" % (n, k))
                times[TIME_POS[n]] = raw
            macb = "".join(c if n in o["event"]["timestamps"] else "." for c, n in
                           zip("MACB", ("modified", "accessed", "entry_modified", "created")))
            if macb != o["event"]["macb"]:
                problems.append("macb %s does not match timestamps for %s" % (o["event"]["macb"], k))
        if None in times:
            problems.append("missing times for %s" % (k,))
            continue
        e = evs[0]["event"]
        if k[2] == "$STANDARD_INFORMATION":
            tup = ("SI",) + tuple(times)
        else:
            tup = ("FN",) + tuple(times) + (e["name"], e["namespace"], e["parent"]["entry"], e["parent"]["sequence"])
        out[k] = (tup, evs)
    return out, problems


def main(argv):
    out, inp = argv[0], argv[1]
    opts = {"truth": {}, "dfxml": {}, "expected": None,
            "donor": os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "fixtures", "mft", "synth.MFT")}
    it = iter(argv[2:])
    for a in it:
        v = next(it)
        if a in ("--truth", "--dfxml"):
            rel, f = v.split("=", 1)
            opts[a[2:]][rel] = f
        elif a == "--expected":
            opts["expected"] = v
    m = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    mft_files = {f["source_id"]: f for f in m["files"] if f.get("artifact") == "mft"}
    events = collections.defaultdict(list)
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            o = json.loads(line)
            if o["source"]["source_id"] in mft_files:
                events[o["source"]["source_id"]].append(o)
    diffs = collections.Counter()
    examples = {}
    totals = collections.Counter()
    problems = []

    def diff(kind, rel, detail):
        diffs[(rel, kind)] += 1
        examples.setdefault((rel, kind), detail)

    for sid, f in sorted(mft_files.items(), key=lambda x: x[1]["relative_path"]):
        rel = f["relative_path"]
        path = os.path.join(inp, *rel.split("/"))
        global RS
        RS = (f.get("mft") or {}).get("record_size") or 1024
        raw = open(path, "rb").read()
        try:
            recs = load_reference(path, raw)
        except (IOError, OSError) as ex:
            # libfsntfs requires record 0 to be $MFT. A single carved record
            # is read behind a donor record 0 (the synthetic volume's $MFT
            # record) and moved back to position 0.
            if len(raw) == RS and opts["donor"]:
                recs = load_via_donor(raw, opts["donor"])
                totals["files_read_behind_donor_record_0"] += 1
            else:
                totals["files_reference_cannot_open"] += 1
                if f["events"]:
                    diff("reference_cannot_open_but_wlp_has_events", rel, str(ex).splitlines()[0])
                continue
        totals["files"] += 1
        wl, probs = wlp_attrs(events[sid])
        problems += ["%s: %s" % (rel, p) for p in probs]
        # reference multiset per owner (base) record
        ref_owner = collections.defaultdict(collections.Counter)
        ext_union = collections.defaultdict(collections.Counter)
        for i, r in recs.items():
            if "error" in r:
                continue
            if r["base"] == 0:
                ref_owner[i].update(r["attrs"])
            else:
                ext_union[r["base"]].update(r["attrs"])
        for owner, c in ext_union.items():
            ref_owner[owner] = ref_owner[owner] | c  # multiset union: libfsntfs already merges listed extensions
        wlp_owner = collections.defaultdict(collections.Counter)
        for (rec, inst, attr), (tup, evs) in wl.items():
            wlp_owner[evs[0]["locator"]["mft_entry"]][tup] += 1
        for owner in sorted(set(ref_owner) | set(wlp_owner)):
            a, b = ref_owner[owner], wlp_owner[owner]
            totals["attributes_reference"] += sum(a.values())
            totals["attributes_wlp"] += sum(b.values())
            totals["attributes_matched"] += sum((a & b).values())
            for t, n in (a - b).items():
                diff("attribute_only_in_reference:" + t[0], rel, (owner, t))
            for t, n in (b - a).items():
                diff("attribute_only_in_wlp:" + t[0], rel, (owner, t))
        # records: sequence and allocation
        res = Resolver(recs)
        for (rec, inst, attr), (tup, evs) in wl.items():
            r = recs.get(rec)
            e0 = evs[0]["event"]
            if r is None or "error" in r:
                diff("wlp_record_reference_unreadable", rel, (rec, r))
                continue
            if r["seq"] != e0["record"]["sequence"]:
                diff("record_sequence", rel, (rec, r["seq"], e0["record"]["sequence"]))
            if r["alloc"] != e0["in_use"]:
                diff("record_in_use", rel, (rec, r["alloc"], e0["in_use"]))
            # paths
            if attr == "$FILE_NAME":
                owner = evs[0]["locator"]["mft_entry"]
                if owner == ROOT and tup[7] == ROOT:
                    want = ("\\", "resolved")
                else:
                    want = res.path(tup[7], tup[8], tup[5])
            else:
                owner = evs[0]["locator"]["mft_entry"]
                n = res.names.get(owner)
                if n is None:
                    want = ("<no name:%d-%d>" % (owner, evs[0]["locator"]["mft_sequence"]), "no_name")
                elif owner == ROOT and n[7] == ROOT:
                    want = ("\\", "resolved")
                else:
                    want = res.path(n[7], n[8], n[5])
            for o in evs:
                totals["paths_compared"] += 1
                got = (o["event"]["path"], o["event"]["path_status"])
                if got != want:
                    diff("path", rel, {"record": rec, "attr": attr, "wlp": got, "rebuilt": want})
        # records libfsntfs reads that WLP reports as damaged or never used are
        # accounted for by the attribute comparison above (they carry no events).

        if rel in opts["truth"]:
            truth_check(rel, json.load(open(opts["truth"][rel], encoding="utf-8")), wl, diff, totals)
        if rel in opts["dfxml"]:
            dfxml_check(rel, open(opts["dfxml"][rel], encoding="latin-1").read(), wl, diff, totals)

    expected = {}
    if opts["expected"]:
        expected = json.load(open(opts["expected"], encoding="utf-8"))["differences"]
    explained, unexplained = {}, {}
    for (rel, kind), n in sorted(diffs.items()):
        key = rel + " | " + kind
        if key in expected and expected[key]["count"] == n:
            explained[key] = n
        else:
            unexplained[key] = {"count": n, "example": examples[(rel, kind)]}
    for key, v in expected.items():
        rel, kind = key.split(" | ", 1)
        if (rel, kind) not in diffs:
            unexplained[key] = {"count": 0, "expected": v["count"], "note": "expected difference did not occur"}
    summary = {"ok": not unexplained and not problems, "totals": dict(totals),
               "explained_differences": explained, "unexplained_differences": unexplained,
               "problems": problems[:50]}
    print(json.dumps(summary, indent=1, ensure_ascii=False, default=str))
    return 0 if summary["ok"] else 1


def si_of(wl, entry):
    for (rec, inst, attr), (tup, evs) in wl.items():
        if attr == "$STANDARD_INFORMATION" and evs[0]["locator"]["mft_entry"] == entry:
            return tup, evs
    return None, None


EPOCH_TICKS = 116444736000000000


def ft_iso(v):
    import datetime
    secs, ticks = divmod(v, 10_000_000)
    d = datetime.datetime(1601, 1, 1) + datetime.timedelta(seconds=secs)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % ticks


def truth_check(rel, truth, wl, diff, totals):
    for t in truth["files"]:
        totals["truth_files"] += 1
        tup, evs = si_of(wl, t["inode"])
        if tup is None:
            diff("truth_no_si", rel, t["path"])
            continue
        want_path = "\\" + t["path"].replace("/", "\\")
        if t["path"] != "Links/target.txt" and evs[0]["event"]["path"] != want_path:
            diff("truth_path", rel, (t["path"], evs[0]["event"]["path"]))
        c, mo, e, a = tup[1:5]
        if "raw_filetime" in t:
            for k, v in (("created", c), ("modified", mo), ("accessed", a)):
                if v != t["raw_filetime"]:
                    diff("truth_raw_time", rel, (t["path"], k, v, t["raw_filetime"]))
            # how WLP shows it: 0 and values past year 9999 must not be valid dates
            for o in evs:
                if o["event"]["timestamps"] == ["entry_modified"]:
                    continue  # MFT-entry-modified is wall clock, not controlled by the generator
                st = o["time"]["status"]
                v = t["raw_filetime"]
                if v == 0 or v > 2650467743999999999:
                    if st == "valid":
                        diff("truth_edge_time_shown_as_date", rel, (t["path"], o["time"]))
                elif st != "valid":
                    diff("truth_real_time_not_valid", rel, (t["path"], o["time"]))
        else:
            for k, v in (("si_created", c), ("si_modified", mo), ("si_accessed", a)):
                if ft_iso(v) != t[k]:
                    diff("truth_time", rel, (t["path"], k, ft_iso(v), t[k]))
        totals["truth_files_checked"] += 1
    tgt = [t for t in truth["files"] if t["path"] == "Links/target.txt"][0]
    paths = set()
    for (rec, inst, attr), (tup, evs) in wl.items():
        if attr == "$FILE_NAME" and evs[0]["locator"]["mft_entry"] == tgt["inode"] and tup[6] != "DOS":
            paths.add(evs[0]["event"]["path"])
    if len(paths) != 121 or "\\Links\\target.txt" not in paths:
        diff("truth_hard_links", rel, len(paths))
    for d in truth["deleted"]:
        name = d.rsplit("/", 1)[1]
        hits = [evs for (rec, inst, attr), (tup, evs) in wl.items()
                if attr == "$FILE_NAME" and tup[5] == name and not evs[0]["event"]["in_use"]]
        if len(hits) != 1 or hits[0][0]["event"]["path"] != "\\" + d.replace("/", "\\"):
            diff("truth_deleted", rel, (d, [h[0]["event"]["path"] for h in hits]))


def dfxml_check(rel, xml, wl, diff, totals):
    for fo in re.findall(r"<fileobject>(.*?)</fileobject>", xml, re.S):
        g = lambda t: (re.search("<%s>(.*?)</%s>" % (t, t), fo) or [None, None])[1]
        ino = int(g("inode"))
        totals["dfxml_files"] += 1
        tup, evs = si_of(wl, ino)
        if tup is None:
            diff("dfxml_no_si", rel, g("filename"))
            continue
        if evs[0]["event"]["path"] != "\\" + g("filename").replace("/", "\\"):
            diff("dfxml_path", rel, (g("filename"), evs[0]["event"]["path"]))
        c, mo, e, a = tup[1:5]
        for v, k in ((mo, "mtime"), (e, "ctime"), (a, "atime"), (c, "crtime")):
            if g(k) is not None and (v - EPOCH_TICKS) // 10_000_000 != int(g(k)):
                diff("dfxml_time", rel, (g("filename"), k, v, g(k)))
        totals["dfxml_files_checked"] += 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
