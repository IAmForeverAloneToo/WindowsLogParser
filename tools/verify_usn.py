#!/usr/bin/env python3
"""Compare WLP's USN events for one journal with the independent reference
(tools/usn_reference.py, dissect.ntfs), record by record and field by field.

usage: python -I tools/verify_usn.py --out WLP_OUT --rel RELATIVE_PATH
                                     --ref REF.jsonl --journal PATH_TO_$J
                                     [--expect N=V ...] [--json]

Records are matched by file offset. Compared: record version, USN, raw
FILETIME (and WLP's rendering of it at 100 ns), file and parent references
(entry and sequence), reason, source-info and attribute bits, security id,
file name and, when the reference was given the $MFT, the full path.

Every difference is classified. Only these explanations are accepted, and
each is checked against the journal bytes or the paths themselves, not taken
on trust:

- ref_skips_after_zeros: dissect.ntfs jumps to the next 4 KiB page when it
  reads four zero bytes, so it misses records that follow zeros inside a page.
  Accepted only for a WLP record with four zero bytes at an 8-byte boundary
  before it in its page, no reference record from there to the page end, and
  a USN equal to its offset plus the journal's constant USN - offset.
- ref_root_dot: dissect.ntfs names the root directory "." in paths
  (\\.\\name); WLP writes \\name. Accepted only for parent entry 5.
- ref_unresolved_wlp_resolved_by_bumped_sequence: WLP follows the mft
  crate's rule that a freed record's sequence is the reference's + 1;
  dissect.ntfs requires equality. Accepted only when WLP's parent_path
  resolved and the reference marks that parent broken.

With --fsntfsinfo, the journal is also compared with libfsntfs's
`fsntfsinfo -U` listing of the same volume (a second independent reader, run
on a disk image): every record's time (to the nanosecond digits it prints),
USN, reason and source flags, name, both references and attributes, matched
by USN.

Anything else is unexplained and fails. --expect name=count pins how many
of each kind there must be (and matched=count), so a change shows up.
"""
import argparse
import json
import sys


MONTHS = {m: i + 1 for i, m in enumerate(
    "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split())}


def parse_fsntfsinfo(path):
    """Records from `fsntfsinfo -U` output (libfsntfs)."""
    recs, cur = [], None
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if line == "USN record:":
            cur = {}
            recs.append(cur)
            continue
        if cur is None or ":" not in line or not line.startswith("\t") or line.startswith("\t\t"):
            continue
        k, v = line.strip().split(":", 1) if line.count(":") == 1 else (line.strip().split("\t")[0], line.split(": ", 1)[1])
        k, v = k.strip(), v.strip()
        if k == "Update time":
            # "Nov 30, 2015 21:15:27.203125000 UTC"
            mon, day, year, hms, _ = v.replace(",", "").split(" ")
            cur["time"] = f"{year}-{MONTHS[mon]:02d}-{int(day):02d}T{hms}Z"
        elif k == "Update sequence number":
            cur["usn"] = int(v)
        elif k == "Update reason flags":
            cur["reasons"] = int(v, 16)
        elif k == "Update source flags":
            cur["source"] = int(v, 16)
        elif k == "Name":
            cur["name"] = v
        elif k == "File reference":
            cur["file"] = v
        elif k == "Parent file reference":
            cur["parent"] = v
        elif k == "File attribute flags":
            cur["attributes"] = int(v, 16)
    return recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--rel", required=True)
    ap.add_argument("--ref", required=True)
    ap.add_argument("--journal", required=True)
    ap.add_argument("--expect", action="append", default=[])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fsntfsinfo")
    a = ap.parse_args()

    wlp = {}
    with open(f"{a.out}/timeline.jsonl", encoding="utf-8") as fh:
        for line in fh:
            v = json.loads(line)
            if v["source"]["relative_path"] != a.rel:
                continue
            wlp[v["locator"]["file_offset"]] = v
    ref = {}
    with open(a.ref, encoding="utf-8") as fh:
        for line in fh:
            v = json.loads(line)
            ref[v["offset"]] = v
    data = open(a.journal, "rb").read()

    deltas = {e["locator"]["usn"] - o for o, e in wlp.items()}
    delta = deltas.pop() if len(deltas) == 1 else None

    counts = {"matched": 0, "fields_compared": 0, "paths_compared": 0}
    unexplained = []

    def kind(k, n=1):
        counts[k] = counts.get(k, 0) + n

    ref_offsets = sorted(ref)

    def skipped_by_page_jump(o):
        """dissect.ntfs reached zeros earlier in this page and jumped past o."""
        page = o - o % 4096
        for z in range(page, o, 8):
            if data[z:z + 4] == b"\0" * 4:
                # the reference must have nothing between the zeros and the page end
                return not any(z <= x < page + 4096 for x in ref_offsets)
        return False

    for o in sorted(set(wlp) - set(ref)):
        e = wlp[o]
        ok = (
            skipped_by_page_jump(o)
            and delta is not None
            and e["locator"]["usn"] == o + delta
        )
        if ok:
            kind("ref_skips_after_zeros")
        else:
            unexplained.append(f"offset {o}: only WLP has this record")
    for o in sorted(set(ref) - set(wlp)):
        unexplained.append(f"offset {o}: only the reference has this record")

    for o in sorted(set(wlp) & set(ref)):
        e, r = wlp[o], ref[o]
        u = e["usn"]
        t = e["time"]
        ft = t.get("filetime") if t["status"] == "valid" else int(t["raw"]) if t.get("raw") else None
        pairs = [
            ("version", u["record_version"], r["version"]),
            ("usn", u["usn"], r["usn"]),
            ("locator.usn", e["locator"]["usn"], r["usn"]),
            ("filetime", ft, r["filetime"]),
            ("file", [u["file_reference"].get("entry"), u["file_reference"].get("sequence")], r["file"][:2]),
            ("parent", [u["parent_reference"].get("entry"), u["parent_reference"].get("sequence")], r["parent"][:2]),
            ("reasons", int(u["reason_flags"], 16), r["reasons"]),
            ("source_info", int(u["source_info_flags"], 16), r["source_info"]),
            ("attributes", int(u["file_attribute_flags"], 16), r["attributes"]),
            ("security_id", u["security_id"], r["security_id"]),
            ("name", u["file_name"], r["name"]),
        ]
        bad = False
        for name, x, y in pairs:
            counts["fields_compared"] += 1
            if x != y:
                bad = True
                unexplained.append(f"offset {o} {name}: WLP {x!r} reference {y!r}")
        if "full_path" in r:
            counts["paths_compared"] += 1
            wp = u["path"].get("full_path")
            rp = r["full_path"]
            r_broken = rp.startswith("<")
            if not r_broken:
                rp = "\\" + rp
            if u["path"]["status"] == "resolved" and not r_broken:
                if wp == rp:
                    kind("paths_equal")
                elif u["parent_reference"].get("entry") == 5 and rp == "\\.\\" + u["file_name"]:
                    kind("ref_root_dot")
                else:
                    bad = True
                    unexplained.append(f"offset {o} path: WLP {wp!r} reference {rp!r}")
            elif u["path"]["status"] != "resolved" and r_broken:
                kind("paths_both_unresolved")
            elif u["path"]["status"] == "resolved" and r_broken and rp.startswith("<broken_reference"):
                kind("ref_unresolved_wlp_resolved_by_bumped_sequence")
            else:
                bad = True
                unexplained.append(
                    f"offset {o} path: WLP {u['path']['status']} {wp!r} reference {rp!r}"
                )
        if not bad:
            counts["matched"] += 1

    if a.fsntfsinfo:
        by_usn = {e["locator"]["usn"]: e for e in wlp.values()}
        fs = parse_fsntfsinfo(a.fsntfsinfo)
        counts["fsntfsinfo_records"] = len(fs)
        for r in fs:
            e = by_usn.get(r["usn"])
            if e is None:
                unexplained.append(f"usn {r['usn']}: only fsntfsinfo has this record")
                continue
            u = e["usn"]
            t = e["time"]["value"] or ""
            # fsntfsinfo prints nine fraction digits; FILETIME has seven
            want_time = t[:-1] + "00Z" if t else None
            pairs = [
                ("time", want_time, r["time"]),
                ("reasons", int(u["reason_flags"], 16), r["reasons"]),
                ("source_info", int(u["source_info_flags"], 16), r["source"]),
                ("name", u["file_name"], r["name"]),
                ("file", f"{u['file_reference']['entry']}-{u['file_reference']['sequence']}", r["file"]),
                ("parent", f"{u['parent_reference']['entry']}-{u['parent_reference']['sequence']}", r["parent"]),
                ("attributes", int(u["file_attribute_flags"], 16), r["attributes"]),
            ]
            ok = True
            for name, x, y in pairs:
                counts["fields_compared"] += 1
                if x != y:
                    ok = False
                    unexplained.append(f"usn {r['usn']} {name}: WLP {x!r} fsntfsinfo {y!r}")
            if ok:
                kind("fsntfsinfo_matched")
        missing = set(by_usn) - {r["usn"] for r in fs}
        for m in sorted(missing):
            unexplained.append(f"usn {m}: fsntfsinfo does not list this record")

    problems = list(unexplained)
    for ex in a.expect:
        k, v = ex.split("=")
        if counts.get(k, 0) != int(v):
            problems.append(f"expected {k}={v}, got {counts.get(k, 0)}")
    result = {"journal": a.rel, "wlp_events": len(wlp), "reference_records": len(ref),
              "usn_minus_offset": delta, "counts": counts,
              "unexplained": unexplained[:50], "unexplained_total": len(unexplained),
              "problems": problems[:50]}
    if a.json:
        print(json.dumps(result, indent=1))
    else:
        print(f"{a.rel}: WLP {len(wlp)} events, reference {len(ref)} records; {counts}; "
              f"unexplained {len(unexplained)}")
        for p in problems[:50]:
            print("  PROBLEM:", p)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
