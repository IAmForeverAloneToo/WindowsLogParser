"""Compare WLP's timeline for every pinned sample with the python-evtx reference.

Test tooling only. usage:
  python -I fixture_check.py <samples-dir> <wlp-output-dir> <ref-cache-dir> <expected.json> [--write-expected]

For each EVTX file in the WLP manifest, the python-evtx reference dump is made
(or reused from the cache), WLP's events for that file are compared record by
record (compare.py), and the result is checked against expected.json, which
lists, per sample, the exact counts of matched/unmatched records and of every
difference category. Any change - better or worse - fails the check, so every
unmatched record and field difference stays accounted for.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import canon  # noqa: E402
import compare  # noqa: E402
import windows_check  # noqa: E402


def windows_refs(samples):
    """{relative_path: {record_id: [payload data]}} from the renderings Windows
    itself produced (samples/windows/*.jsonl), when those files are present."""
    out = {}
    base = os.path.join(samples, "omerbenamram-evtx", "windows")
    pairs = []
    if os.path.exists(os.path.join(base, "samples.jsonl")):
        for line in open(os.path.join(base, "samples.jsonl"), encoding="utf-8"):
            o = json.loads(line)
            pairs.append(("omerbenamram-evtx/" + o["sample"], o))
    if os.path.exists(os.path.join(base, "types.evtx.jsonl")):
        for line in open(os.path.join(base, "types.evtx.jsonl"), encoding="utf-8"):
            pairs.append(("omerbenamram-evtx/windows/types.evtx", json.loads(line)))
    for rel, o in pairs:
        if "xml" in o:
            data = compare.data_from_leaves(canon.leaves(o["xml"]))
            out.setdefault(rel, {}).setdefault(o["record_id"], []).append(data)
    return out


def make_arbiter(wrefs):
    """A python-evtx value that differs from WLP's is settled by Windows' own
    rendering of the same record and position, when there is one."""
    def arbiter(rid, i, cd, ref_value):
        for wd in wrefs.get(rid, []):
            if len(wd) != len(cd) or [x[0] for x in wd] != [x[0] for x in cd]:
                continue
            w, c = wd[i][1], cd[i][1]
            cn = None if c is None else windows_check.xml_norm_text(c)
            if w == c or w == cn:
                return "ref-defect:windows-agrees-with-wlp"
            wc = windows_check.windows_class(w, cn)
            if wc and w != ref_value:
                # Windows contradicts python-evtx; WLP's own difference from
                # Windows is one the Windows check explains
                return "ref-defect:windows-contradicts-ref;wlp-vs-windows:" + wc
        return None
    return arbiter


def load_ref(path):
    ref, errs = [], []
    with open(path, encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            if "leaves" in o:
                ref.append(compare.from_ref(o))
            else:
                errs.append(o)
    return ref, errs


def main():
    samples, out, cache, expected_path = sys.argv[1:5]
    write = "--write-expected" in sys.argv
    os.makedirs(cache, exist_ok=True)
    manifest = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    by_rel = {}
    tl = os.path.join(out, "timeline.jsonl")
    # one pass over the timeline, grouped by file
    with open(tl, encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            by_rel.setdefault(o["source"]["relative_path"], []).append(o)
    results = {}
    wrefs = windows_refs(samples)
    for fe in manifest["files"]:
        if fe.get("artifact") != "evtx":
            continue
        rel = fe["relative_path"]
        src = os.path.join(samples, *rel.split("/"))
        refp = os.path.join(cache, rel.replace("/", "__") + ".ref.jsonl")
        if not os.path.exists(refp):
            with open(refp + ".tmp", "w", encoding="utf-8") as w:
                subprocess.run([sys.executable, "-I", os.path.join(HERE, "ref_pyevtx.py"), src, "--include-inactive"],
                               stdout=w, check=True)
            os.replace(refp + ".tmp", refp)
        ref, ref_errs = load_ref(refp)
        tmp = os.path.join(cache, "_cand.jsonl")
        with open(tmp, "w", encoding="utf-8") as w:
            for o in by_rel.get(rel, []):
                w.write(json.dumps(o) + "\n")
        cand, _ = compare.read_wlp(tmp)
        r = compare.compare(ref, cand, detail=2, arbiter=make_arbiter(wrefs.get(rel, {})))
        # why each WLP event without a reference record has none
        err_ids = {e.get("record_id") for e in ref_errs if e.get("record_id") is not None}
        why = {}
        for rid in r["unmatched_cand"]:
            k = ("ref-failed-on-this-record" if rid in err_ids
                 else "ref-read-no-records-from-file" if not ref
                 else "ref-has-no-such-record")
            why[k] = why.get(k, 0) + 1
        results[rel] = {
            "disposition": fe["disposition"],
            "wlp_events": fe["events"],
            "wlp_errors": fe["errors"],
            "wlp_warnings": fe["warnings"],
            "ref_records": r["ref_records"],
            "ref_error_lines": len(ref_errs),
            "matched": r["matched"],
            "unmatched_ref": len(r["unmatched_ref"]),
            "unmatched_wlp": len(r["unmatched_cand"]),
            "unmatched_wlp_reasons": dict(sorted(why.items())),
            "diff_counts": r["diff_counts"],
            "examples": r["examples"],
        }
    os.remove(os.path.join(cache, "_cand.jsonl")) if os.path.exists(os.path.join(cache, "_cand.jsonl")) else None
    strip = {k: {kk: vv for kk, vv in v.items() if kk != "examples"} for k, v in results.items()}
    if write:
        with open(expected_path, "w", encoding="utf-8") as w:
            json.dump(strip, w, indent=1, sort_keys=True)
            w.write("\n")
        print("wrote", expected_path)
    with open(os.path.join(out, "fixture-comparison.json"), "w", encoding="utf-8") as w:
        json.dump(results, w, indent=1, sort_keys=True, ensure_ascii=False)
    expected = json.load(open(expected_path, encoding="utf-8"))
    bad = []
    for rel in sorted(set(expected) | set(strip)):
        if expected.get(rel) != strip.get(rel):
            bad.append(rel)
    tot = {"files": len(strip), "ref_records": sum(v["ref_records"] for v in strip.values()),
           "wlp_events": sum(v["wlp_events"] for v in strip.values()),
           "matched": sum(v["matched"] for v in strip.values()),
           "unmatched_ref": sum(v["unmatched_ref"] for v in strip.values()),
           "unmatched_wlp": sum(v["unmatched_wlp"] for v in strip.values())}
    print(json.dumps({"totals": tot, "mismatching_samples": bad}, indent=1))
    for rel in bad:
        print("EXPECTED", json.dumps(expected.get(rel), sort_keys=True))
        print("GOT     ", json.dumps(strip.get(rel), sort_keys=True))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
