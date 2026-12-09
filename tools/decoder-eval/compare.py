"""Compare a candidate decoder's per-record output with the python-evtx reference.

Test tooling only. usage:
  python -I compare.py <ref.jsonl> <candidate-kind: rust-xml|velocidex|wlp> <candidate-file> [--detail N]

Prints one JSON summary. Every reference record is either matched or listed as
unmatched, every candidate record likewise, and every field difference is
counted by category with examples.
"""
import collections
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canon  # noqa: E402

# ---------- normalisation into a shared record shape ----------


ARRAY_RENDER = re.compile(r"^(?:<string>.*?</string>\n)+$", re.S)


def data_from_leaves(lv, expand_arrays=False):
    out = []
    for path, attrs, text in lv:
        if path == "Event/EventData/Data":
            if expand_arrays and ARRAY_RENDER.match(text):
                # python-evtx renders an array substitution (string, integer,
                # float, GUID, time... arrays) inside one <Data> as a list of
                # <string> items; Windows and the Rust renderer emit one <Data>
                # (same Name) per element. Expand so the values compare positionally.
                for item in re.findall(r"<string>(.*?)</string>\n", text, re.S):
                    out.append([attrs.get("Name"), item, "array-expanded"])
                continue
            out.append([attrs.get("Name"), text])
        elif path.startswith("Event/EventData/") and path != "Event/EventData/Data":
            out.append(["<" + path[len("Event/EventData/"):] + ">", text])
        elif path.startswith("Event/UserData/"):
            # every element and attribute of UserData, positionally
            if expand_arrays and ARRAY_RENDER.match(text):
                for item in re.findall(r"<string>(.*?)</string>\n", text, re.S):
                    out.append(["<" + path[len("Event/UserData/"):] + ">", item, "array-expanded"])
                continue
            out.append(["<" + path[len("Event/UserData/"):] + ">", text])
            for k, v in attrs.items():
                out.append(["<" + path[len("Event/UserData/"):] + "@" + k + ">", v])
    return out


def from_ref(rec):
    k = rec["key"]
    t = canon.time_to_ticks(k.get("system_time"))
    return {
        "record_id": rec["record_id"],
        "header_filetime": rec.get("header_filetime"),
        "provider": k.get("provider"),
        "event_id": k.get("event_id"),
        "channel": k.get("channel"),
        "computer": k.get("computer"),
        "event_record_id": k.get("event_record_id"),
        "time": t,
        "filetime_subs": rec.get("filetime_subs", []),
        "raw_string_arrays": rec.get("raw_string_arrays", []),
        "raw_bools": rec.get("raw_bools", []),
        "data": data_from_leaves(rec["leaves"], expand_arrays=True),
        "leaves": rec["leaves"],
    }


def read_rust_xml(path):
    recs, errs = [], []
    cur, buf = None, []

    def flush():
        if cur is None:
            return
        xml = "".join(buf)
        xml = re.sub(r"^<\?xml[^>]*\?>", "", xml.strip())
        try:
            lv = canon.leaves(xml)
        except Exception as e:  # noqa: BLE001
            errs.append({"record_id": cur, "error": "xml: %r" % e})
            return
        k = canon.key_fields(lv)
        recs.append({
            "record_id": cur, "header_filetime": None,
            "provider": k.get("provider"), "event_id": k.get("event_id"),
            "channel": k.get("channel"), "computer": k.get("computer"),
            "event_record_id": k.get("event_record_id"),
            "time": canon.time_to_ticks(k.get("system_time")),
            "data": data_from_leaves(lv), "leaves": lv,
        })

    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r"^Record (\d+)$", line.rstrip("\n"))
            if m:
                flush()
                cur, buf = int(m.group(1)), []
            else:
                buf.append(line)
    flush()
    return recs, errs


def _vstr(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=False)
    return str(v)


def _flatten(prefix, v, out):
    if isinstance(v, dict):
        for k, x in v.items():
            _flatten(prefix + "/" + k if prefix else k, x, out)
    elif isinstance(v, list):
        for x in v:
            _flatten(prefix, x, out)
    else:
        out.append(["<" + prefix + ">", _vstr(v)])


def read_velocidex(path):
    recs, errs = [], []
    with open(path, encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            if "error" in o:
                errs.append(o)
                continue
            ev = o.get("event") or {}
            sy = ev.get("System", {})
            eid = sy.get("EventID")
            if isinstance(eid, dict):
                eid = eid.get("Value")
            st = (sy.get("TimeCreated") or {}).get("SystemTime")
            t = None
            if isinstance(st, (int, float)):
                # Velocidex exposes FILETIME as float seconds since 1970
                t = (int(round(st * 10_000_000)) + 116444736000000000, 7)
            elif isinstance(st, str):
                # forwarded (WEC) events carry SystemTime as text
                t = canon.time_to_ticks(st)
            data = []
            ed = ev.get("EventData")
            if isinstance(ed, dict):
                if list(ed.keys()) == ["Data"] and isinstance(ed["Data"], list):
                    for x in ed["Data"]:
                        if isinstance(x, dict):
                            data.append([x.get("Name"), _vstr(x.get("Value"))])
                        else:
                            data.append([None, _vstr(x)])
                elif list(ed.keys()) == ["Data"]:
                    data.append([None, _vstr(ed["Data"])])
                else:
                    for k2, v in ed.items():
                        data.append([k2, _vstr(v)])
            ud = ev.get("UserData")
            if ud is not None:
                _flatten("", ud, data)
            recs.append({
                "record_id": o["record_id"], "header_filetime": o["header_filetime"],
                "provider": (sy.get("Provider") or {}).get("Name"),
                "event_id": None if eid is None else str(eid),
                "channel": sy.get("Channel"), "computer": sy.get("Computer"),
                "event_record_id": None if sy.get("EventRecordID") is None else str(sy.get("EventRecordID")),
                "time": t, "data": data, "leaves": None,
            })
    return recs, errs


def read_wlp(path, source_rel=None):
    """WLP timeline.jsonl; with source_rel, only that input file's events."""
    recs, errs = [], []
    with open(path, encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            if source_rel is not None and o["source"]["relative_path"] != source_rel:
                continue
            e = o["event"]
            t = o["time"]
            ticks = (t["filetime"], 7) if t["status"] == "valid" else None
            lv = e["elements"]
            recs.append({
                "record_id": o["locator"]["record_number"],
                "header_filetime": o["written_time"].get("filetime"),
                "provider": e.get("provider"), "event_id": e.get("event_id"),
                "channel": e.get("channel"), "computer": e.get("computer"),
                "event_record_id": e.get("event_record_id"),
                "time": ticks, "data": data_from_leaves(lv), "leaves": lv,
            })
    return recs, errs


# ---------- value equivalence ----------

HEX = re.compile(r"^0x[0-9a-fA-F]+$")
GUID = re.compile(r"^\{?([0-9a-fA-F-]{36})\}?$")


B64 = re.compile(r"^[A-Za-z0-9+/]+=*$")
HEXBYTES = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")
DEC = re.compile(r"^-?\d+$")


def _float(x):
    t = {"1.#INF": "inf", "-1.#INF": "-inf", "-1.#IND": "nan", "1.#IND": "nan", "1.#QNAN": "nan", "-1.#QNAN": "nan"}.get(x, x)
    try:
        return float(t)
    except (TypeError, ValueError):
        return None


def _ref_dropped(ch):
    u = ord(ch)
    return (u < 0x20 and ch not in "\t\n\r") or u == 0x7F or u == 0xFEFF


def classify(a, b):
    """'exact', or an equivalence class name when the values are the same datum
    rendered differently, or 'different'."""
    if a == b:
        return "exact"
    if (a is None and b == "") or (b is None and a == ""):
        return "equiv:empty-vs-absent"
    if a is None or b is None:
        return "different"
    if a == "0001-01-01 00:00:00" and b == "1601-01-01T00:00:00.0000000Z":
        # a zero FILETIME: python-evtx's float conversion falls back to datetime.min
        return "equiv:zero-filetime"
    if a == "" and b and all(ord(ch) < 0x20 and ch not in "\t\n\r" for ch in b):
        # python-evtx renders a string made only of C0 control characters as
        # empty; the candidate keeps them (checked against the raw substitution)
        return "ref-loss:control-characters"
    if a.lower() in ("true", "false") and a.lower() == b.lower():
        return "equiv:bool-case"
    if DEC.match(a) and HEX.match(b) and int(a) == int(b, 16):
        return "equiv:int-radix"
    if HEXBYTES.match(b) and B64.match(a) and len(a) % 4 == 0:
        import base64
        try:
            if base64.b64decode(a) == bytes.fromhex(b):
                return "equiv:binary-base64-vs-hex"
        except Exception:  # noqa: BLE001
            pass
    if HEX.match(a) and HEX.match(b) and int(a, 16) == int(b, 16):
        return "equiv:hex-width"
    ga, gb = GUID.match(a), GUID.match(b)
    if ga and gb and ga.group(1).lower() == gb.group(1).lower():
        return "equiv:guid-braces-case"
    if a.replace("\r\n", "\n").replace("\r", "\n") == b.replace("\r\n", "\n").replace("\r", "\n"):
        # the reference XML goes through an XML parser, which turns CRLF and a
        # lone CR into LF (XML 1.0 section 2.11)
        return "equiv:xml-newline"
    if a != b and a == "".join(ch for ch in b if not _ref_dropped(ch)):
        # python-evtx drops C0 controls (other than tab/LF/CR), DEL and U+FEFF
        # from string values; the candidate keeps them
        return "ref-loss:control-characters"
    if a.strip() == b.strip():
        return "equiv:whitespace"
    fa, fb = _float(a), _float(b)
    if fa is not None and fb is not None and ("." in a + b or "e" in (a + b).lower() or "#" in a or "n" in (a + b).lower()):
        import math
        import decimal
        import struct

        def f32(v):
            try:
                return struct.unpack("<f", struct.pack("<f", v))[0]
            except (OverflowError, struct.error):
                return None
        try:
            da, db = decimal.Decimal(a), decimal.Decimal(b)
            dec_close = da.is_finite() and db.is_finite() and db != 0 and abs((da - db) / db) < decimal.Decimal("1e-6")
        except decimal.InvalidOperation:
            dec_close = False
        if (math.isnan(fa) and math.isnan(fb)) or fa == fb or math.isclose(fa, fb, rel_tol=1e-6) \
                or dec_close or (f32(fa) is not None and f32(fa) == f32(fb) and f32(fa) != 0):
            # same float printed with different digits (Windows prints %g-style;
            # float32 values compared at float32 precision)
            return "equiv:float-format"
    ta, tb = canon.time_to_ticks(a), canon.time_to_ticks(b)
    if ta and tb and abs(ta[0] - tb[0]) <= 30:
        # python-evtx converts FILETIME through a float: up to ~3us off
        return "equiv:time-format"
    return "different"


def norm_leaves(lv):
    """Drop empty-valued attributes (python-evtx renders absent optional
    substitutions as attr=""; Windows and the Rust renderer omit them)."""
    out = []
    for path, attrs, text in lv:
        out.append([path, {k: v for k, v in attrs.items() if v != ""}, text])
    return out


def arrays_explain(r, cd):
    """True when removing each raw array (as a contiguous run of values) from the
    candidate payload, and every array-expanded entry from the reference payload,
    leaves identical remainders."""
    rest_c = list(cd)
    for arr in r["raw_string_arrays"]:
        n = len(arr)
        vals = [x[1] for x in rest_c]
        hit = None
        for i in range(0, len(vals) - n + 1):
            if vals[i:i + n] == arr:
                hit = i
                break
        if hit is None:
            return False
        rest_c = rest_c[:hit] + rest_c[hit + n:]
    # reference entries that python-evtx produced from an array rendering are
    # replaced by the raw arrays; an array with no non-empty item renders as an
    # empty element, so empty values are dropped on both sides
    rest_r = [x[:2] for x in r["data"] if len(x) == 2]
    rc = [x for x in rest_c if x[1] != ""]
    rr = [x for x in rest_r if x[1] != ""]
    return len(rr) == len(rc) and all(
        a[0] == b[0] and classify(a[1], b[1]) != "different" for a, b in zip(rr, rc))


def compare(ref, cand, detail=5, arbiter=None):
    """arbiter(record_id, index, cand_data) -> category or None: consulted for a
    payload value that classify() calls 'different' (fixture_check passes one
    backed by Windows' own rendering of the same record)."""
    diffs = collections.Counter()
    examples = collections.defaultdict(list)

    def note(cat, rid, info):
        diffs[cat] += 1
        if len(examples[cat]) < detail:
            examples[cat].append({"record_id": rid, **info})

    by_id = collections.defaultdict(collections.deque)
    for c in cand:
        by_id[c["record_id"]].append(c)
    matched = 0
    unmatched_ref = []
    for r in ref:
        q = by_id.get(r["record_id"])
        if not q:
            unmatched_ref.append(r["record_id"])
            continue
        c = q.popleft()
        matched += 1
        rid = r["record_id"]
        for f in ("provider", "event_id", "channel", "computer", "event_record_id"):
            cls = classify(r[f], c[f])
            if cls != "exact":
                note("field:%s:%s" % (f, cls), rid, {"ref": r[f], "cand": c[f]})
        if c["header_filetime"] is not None and r["header_filetime"] != c["header_filetime"]:
            note("field:header_filetime:different", rid, {"ref": r["header_filetime"], "cand": c["header_filetime"]})
        # SystemTime: reference has microseconds (python datetime); compare
        # candidate at the reference's precision, and flag sub-us loss separately.
        if c["time"] is None and r["filetime_subs"] == [0]:
            note("field:system_time:zero-filetime-reported-invalid", rid, {"raw": 0})
        elif r["time"] is None or c["time"] is None:
            if r["time"] != c["time"]:
                note("field:system_time:missing", rid, {"ref": r["time"], "cand": c["time"]})
        else:
            rt, _ = r["time"]
            ct, cdig = c["time"]
            if ct in r["filetime_subs"]:
                pass  # exact to 100ns against the raw FILETIME
            elif abs(rt - ct) <= 15:
                # python-evtx's rendered time is float-derived (~1us); without a raw
                # FILETIME to check against we can only say it agrees to ~1.5us
                note("field:system_time:agrees-to-1us-only", rid, {"ref_ticks": rt, "cand_ticks": ct,
                                                                   "raw": r["filetime_subs"]})
            else:
                note("field:system_time:different", rid, {"ref_ticks": rt, "cand_ticks": ct,
                                                          "delta_100ns": ct - rt, "raw": r["filetime_subs"]})
        # payload, positional, repeated and unnamed values included
        rd, cd = r["data"], c["data"]
        if r["raw_string_arrays"] and [x[:2] for x in rd] != cd and arrays_explain(r, cd):
            # python-evtx's string-array rendering is defective (drops empty
            # items, mis-splits); every raw array, decoded independently from
            # the substitution bytes, appears intact and in order in the
            # candidate, and everything else matches.
            note("payload:ref-defect:string-array-verified-raw", rid, {"raw": r["raw_string_arrays"][:2]})
            rd = cd
        if any(len(x) > 2 for x in rd):
            note("payload:equiv:array-expanded", rid, {})
            rd = [x[:2] for x in rd]
        if len(rd) != len(cd):
            # python-evtx emits empty elements for absent optional substitutions;
            # Windows and the Rust renderer omit them. Drop empty unnamed entries.
            def drop_empty(xs):
                return [x for x in xs if not (x[1] == "" and (x[0] is None or x[0].startswith("<")))]
            rd2, cd2 = drop_empty(rd), drop_empty(cd)
            if len(rd2) == len(cd2):
                note("payload:equiv:empty-optional-omitted", rid, {"ref": rd[:6], "cand": cd[:6]})
                rd, cd = rd2, cd2
        if len(rd) != len(cd):
            note("payload:length", rid, {"ref_len": len(rd), "cand_len": len(cd),
                                          "ref": rd[:12], "cand": cd[:12]})
        for i, (x, y) in enumerate(zip(rd, cd)):
            if x[0] != y[0]:
                note("payload:name", rid, {"index": i, "ref": x[0], "cand": y[0]})
            cls = classify(x[1], y[1])
            if cls == "different" and x[1] in ("True", "False") and DEC.match(y[1] or "") \
                    and int(y[1]) in r["raw_bools"] and (int(y[1]) != 0) == (x[1] == "True"):
                # python-evtx collapses BOOL to True/False; the candidate keeps the
                # raw int32, confirmed present in the record's raw BOOL values
                cls = "equiv:bool-raw-int"
            if cls == "different" and arbiter is not None:
                cls = arbiter(rid, i, cd, x[1]) or cls
            if cls != "exact":
                note("payload:value:" + cls, rid, {"index": i, "name": x[0], "ref": x[1], "cand": y[1]})
        # full XML leaves where the candidate renders XML
        if c["leaves"] is not None:
            def system(lv):
                # an element left empty by an absent optional substitution is
                # rendered empty by python-evtx and omitted by Windows/Rust
                return [x for x in norm_leaves(lv) if x[0].startswith("Event/System")
                        and not (x[2] == "" and not x[1])]
            def extra(lv):
                return sorted({x[0].split("/")[1] for x in lv if x[0].count("/") >= 1
                               and x[0].split("/")[1] not in ("System", "EventData", "UserData")})
            if extra(r["leaves"]) != extra(c["leaves"]):
                note("xml:other-top-level-elements", rid, {"ref": extra(r["leaves"]), "cand": extra(c["leaves"])})
            rl, cl = system(r["leaves"]), system(c["leaves"])
            if len(rl) != len(cl):
                note("xml:leaf-count", rid, {"ref": len(rl), "cand": len(cl)})
            for i, (x, y) in enumerate(zip(rl, cl)):
                if x[0] != y[0]:
                    note("xml:path", rid, {"index": i, "ref": x[0], "cand": y[0]})
                    break
                if x[1] != y[1]:
                    for k in set(x[1]) | set(y[1]):
                        cls = classify(x[1].get(k), y[1].get(k))
                        if cls != "exact" and not (x[0] == "Event/System/TimeCreated" and k == "SystemTime"):
                            note("xml:attr:" + cls, rid, {"path": x[0], "attr": k, "ref": x[1].get(k), "cand": y[1].get(k)})
                cls = classify(x[2], y[2])
                if cls != "exact":
                    note("xml:text:" + cls, rid, {"path": x[0], "ref": x[2], "cand": y[2]})
    unmatched_cand = [c["record_id"] for q in by_id.values() for c in q]
    return {
        "ref_records": len(ref), "cand_records": len(cand), "matched": matched,
        "unmatched_ref": unmatched_ref, "unmatched_cand": unmatched_cand,
        "diff_counts": dict(sorted(diffs.items())), "examples": examples,
    }


def main():
    ref_path, kind, cand_path = sys.argv[1:4]
    detail = int(sys.argv[sys.argv.index("--detail") + 1]) if "--detail" in sys.argv else 3
    ref, ref_errs = [], []
    with open(ref_path, encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            if "leaves" not in o:
                ref_errs.append(o)
            else:
                ref.append(from_ref(o))
    reader = {"rust-xml": read_rust_xml, "velocidex": read_velocidex, "wlp": read_wlp}[kind]
    if kind == "wlp" and "--source" in sys.argv:
        cand, cerrs = read_wlp(cand_path, sys.argv[sys.argv.index("--source") + 1])
    else:
        cand, cerrs = reader(cand_path)
    out = compare(ref, cand, detail)
    out["ref_errors"] = ref_errs
    out["cand_errors"] = cerrs[:20]
    out["cand_error_count"] = len(cerrs)
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1)
    print()


if __name__ == "__main__":
    main()
