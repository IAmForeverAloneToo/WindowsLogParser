"""Compare WLP's events with the XML Windows itself rendered (wevtapi EvtRender)
for the same records, published with the pinned samples in samples/windows/.

Test tooling only. usage:
  python -I windows_check.py <wlp-output-dir> <samples-dir> <expected.json> [--write-expected]

Windows' XML is parsed with Python's XML parser, which turns CRLF into LF and
tabs/newlines in attribute values into spaces, so values are compared with
that normalisation applied to WLP's side too ('equiv:xml-normalised'). Every
other difference is counted by category, and the counts must equal expected.json.
"""
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canon  # noqa: E402
import compare  # noqa: E402


def xml_norm_text(s):
    return s.replace("\r\n", "\n").replace("\r", "\n")


def xml_norm_attr(s):
    return re.sub(r"[\t\n\r]", " ", s.replace("\r\n", " "))


def _unrep(c):
    u = ord(c)
    return (u < 0x20 and c not in "\t\n\r") or u in (0xFFFE, 0xFFFF)


def windows_class(a, b):
    """Known, explained differences between Windows' XML and WLP."""
    if a is None or b is None:
        return None
    if len(a) == len(b) and a != b and all(x == y or (x == "_" and _unrep(y)) for x, y in zip(a, b)):
        # Windows' XML writes '_' for characters XML 1.0 cannot carry; WLP keeps them
        return "wlp-keeps-chars-xml-cannot-carry"
    if a in ("true", "false") and re.fullmatch(r"-?\d+", b) and (int(b) != 0) == (a == "true"):
        return "decoder-diff:bool-rendered-as-integer"
    if len(a) == len(b) and a != b:
        ok = True
        for x, y in zip(a, b):
            if x == y:
                continue
            if 0x80 <= ord(x) <= 0x9F:
                try:
                    if bytes([ord(x)]).decode("cp1252") == y:
                        continue
                except UnicodeDecodeError:
                    pass
            ok = False
            break
        if ok:
            # ANSI string bytes 0x80-0x9F: decoder uses Windows-1252, Windows' XML showed U+0080-U+009F
            return "decoder-diff:ansi-bytes-0x80-0x9f"
    if a.rstrip() == b and a != b:
        return "decoder-diff:trailing-whitespace-after-cdata"
    return None


def main():
    out, samples, expected_path = sys.argv[1:4]
    write = "--write-expected" in sys.argv
    wlp = collections.defaultdict(list)
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            if o["source"].get("artifact") != "evtx":
                continue
            wlp[(o["source"]["relative_path"], o["locator"]["record_number"])].append(o)
    refs = []
    base = os.path.join(samples, "omerbenamram-evtx", "windows")
    for line in open(os.path.join(base, "samples.jsonl"), encoding="utf-8"):
        o = json.loads(line)
        refs.append(("omerbenamram-evtx/" + o["sample"], o))
    for line in open(os.path.join(base, "types.evtx.jsonl"), encoding="utf-8"):
        o = json.loads(line)
        refs.append(("omerbenamram-evtx/windows/types.evtx", o))
    counts = collections.Counter()
    per_cat = collections.defaultdict(list)
    per_sample = collections.defaultdict(collections.Counter)

    def note(sample, cat, ex):
        counts[cat] += 1
        per_sample[sample][cat] += 1
        if len(per_cat[cat]) < 4:
            per_cat[cat].append(ex)

    for rel, o in refs:
        rid = o["record_id"]
        if "xml" not in o:
            note(rel, "windows-could-not-render", {"record_id": rid, "error": {k: v for k, v in o.items() if k.endswith("error")}})
            continue
        cands = wlp.get((rel, rid), [])
        try:
            wl = canon.leaves(o["xml"])
        except Exception as e:  # noqa: BLE001
            note(rel, "windows-xml-unparsable-here", {"record_id": rid, "error": str(e)})
            continue
        if not cands:
            note(rel, "no-wlp-event", {"record_id": rid})
            continue
        # pick the candidate whose System matches best (duplicate record numbers)
        best, best_bad = None, None
        for c in cands:
            bad = []
            cl = c["event"]["elements"]
            wl_ = [x for x in wl if not x[0].startswith("Event/RenderingInfo")]
            cl_ = [x for x in cl if not x[0].startswith("Event/RenderingInfo")]
            if len(wl_) != len(cl_):
                bad.append(("element-count", {"windows": len(wl_), "wlp": len(cl_)}))
            for i, (a, b) in enumerate(zip(wl_, cl_)):
                if a[0] != b[0]:
                    bad.append(("path", {"index": i, "windows": a[0], "wlp": b[0]}))
                    break
                for k in set(a[1]) | set(b[1]):
                    va, vb = a[1].get(k), b[1].get(k)
                    vb_n = None if vb is None else xml_norm_attr(vb)
                    if va == vb:
                        continue
                    cls = "equiv:xml-normalised" if va == vb_n else compare.classify(va, vb_n)
                    if cls != "exact":
                        bad.append(("attr:" + cls, {"path": a[0], "attr": k, "windows": va, "wlp": vb}))
                if a[2] != b[2]:
                    cls = "equiv:xml-normalised" if a[2] == xml_norm_text(b[2]) else (
                        windows_class(a[2], xml_norm_text(b[2])) or compare.classify(a[2], xml_norm_text(b[2])))
                    if cls != "exact":
                        bad.append(("text:" + cls, {"path": a[0], "windows": a[2], "wlp": b[2]}))
            if best_bad is None or len(bad) < len(best_bad):
                best, best_bad = c, bad
        if not best_bad:
            note(rel, "identical", None)
        elif all(":equiv:" in c for c, _ in best_bad):
            note(rel, "equivalent", None)
            for c, ex in best_bad:
                note(rel, "detail:" + c, dict(ex, record_id=rid))
        elif all(":equiv:" in c or ":wlp-keeps" in c or ":decoder-diff:" in c for c, _ in best_bad):
            note(rel, "explained-difference", None)
            for c, ex in best_bad:
                note(rel, "detail:" + c, dict(ex, record_id=rid))
        else:
            note(rel, "different", {"record_id": rid})
            for c, ex in best_bad:
                note(rel, "detail:" + c, dict(ex, record_id=rid))
    result = {k: dict(sorted(v.items())) for k, v in sorted(per_sample.items())}
    if write:
        json.dump(result, open(expected_path, "w", encoding="utf-8"), indent=1, sort_keys=True)
        open(expected_path, "a", encoding="utf-8").write("\n")
    with open(os.path.join(out, "windows-comparison.json"), "w", encoding="utf-8") as w:
        json.dump({"totals": dict(sorted(counts.items())), "examples": per_cat, "per_sample": result}, w, indent=1, ensure_ascii=False)
    expected = json.load(open(expected_path, encoding="utf-8"))
    bad = sorted(k for k in set(expected) | set(result) if expected.get(k) != result.get(k))
    print(json.dumps({"totals": dict(sorted(counts.items())), "mismatching_samples": bad}, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
