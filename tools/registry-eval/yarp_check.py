"""Compare WLP's registry output with yarp, an independent registry library
(test tooling only; yarp is GPL-3.0 and never part of WLP).

usage: python -I tools/registry-eval/yarp_check.py <samples-root> <wlp-output-dir> <expected.json> [--write-actual <file>]

<samples-root> holds input/ (the tree WLP was run on) and reference/ (hives
recovered by Windows itself, published with yarp's test data).

For every hive in WLP's manifest, yarp opens the same hive (with the same
.LOG/.LOG1/.LOG2 files, which yarp recovers in memory when the hive is dirty)
and walks every key. The two are compared key by key: full path, raw
last-write FILETIME, and every value's name, type, data length and SHA-256.
Every difference is counted by kind. The counts must equal the explained
counts in <expected.json>; a hive not listed there must have no difference.
WLP's recovered hives are also compared with the hives Windows recovered, and
WLP's time-zone findings with values decoded here from yarp's reading of the
same keys and with the values regipy publishes for its SYSTEM sample.
Exit status 1 on any unexplained or missing difference.
"""
import collections
import datetime
import hashlib
import json
import os
import struct
import sys

from yarp import Registry


def yarp_keys(hive_path, logs):
    """{path: [record, ...]} plus metadata, from yarp."""
    meta = {}
    fh = open(hive_path, "rb")
    opened = [fh]
    try:
        hive = Registry.RegistryHive(fh)
    except Exception as e:  # yarp refuses the file
        meta["open_error"] = "%s: %s" % (type(e).__name__, e)
        return {}, meta
    meta["dirty"] = bool(hive.registry_file.baseblock.is_file_dirty)
    if logs and meta["dirty"]:
        by = {".log": None, ".log1": None, ".log2": None}
        for l in logs:
            ext = os.path.splitext(l)[1].lower()
            if ext in by:
                f = open(l, "rb")
                opened.append(f)
                by[ext] = f
        try:
            r = hive.recover_auto(by[".log"], by[".log1"], by[".log2"])
            meta["recovered"] = bool(r.recovered)
        except Exception as e:
            meta["recovery_error"] = "%s: %s" % (type(e).__name__, e)
    keys = collections.defaultdict(list)
    errors = []

    def walk(key, path):
        rec = {"lw": key.key_node.get_last_written_timestamp(), "values": []}
        try:
            for v in key.values():
                try:
                    d = v.data_raw()
                    rec["values"].append((v.name(), v.type_raw(), len(d), hashlib.sha256(d).hexdigest()))
                except Exception as e:
                    rec["values"].append((v.name(), "error:" + type(e).__name__))
        except Exception as e:
            errors.append("values of %r: %s" % (path, type(e).__name__))
        rec["values"].sort(key=repr)
        keys[path].append(rec)
        try:
            for sk in key.subkeys():
                walk(sk, (path + "\\" if path else "") + sk.name())
        except Exception as e:
            errors.append("subkeys of %r: %s: %s" % (path, type(e).__name__, e))

    try:
        root = hive.root_key()
        walk(root, "")
    except Exception as e:
        meta["walk_error"] = "%s: %s" % (type(e).__name__, e)
    if errors:
        meta["walk_errors"] = errors[:5]
        meta["walk_error_count"] = len(errors)
    for f in opened:
        f.close()
    return keys, meta


def wlp_keys(out):
    keys = collections.defaultdict(lambda: collections.defaultdict(list))
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            o = json.loads(line)
            if o["source"].get("artifact") != "registry_hive":
                continue
            if o["registry"]["event_type"] != "key_last_write":
                continue  # an event from a value parser, not a key (docs/registry-artifacts.md)
            t = o["time"]
            lw = t["filetime"] if t["status"] == "valid" else int(t.get("raw") or 0)
            vals = sorted(
                ((v["name"], v["type_code"], v["data_length"], v["data_sha256"]) for v in o["registry"]["values"]),
                key=repr,
            )
            keys[o["source"]["relative_path"]][o["registry"]["key_path"]].append({"lw": lw, "values": vals})
    return keys


def compare(ref, got):
    """Counts of differences between two {path: [records]} maps."""
    c = collections.Counter()
    ex = collections.defaultdict(list)
    for p in sorted(set(ref) | set(got)):
        a, b = ref.get(p, []), got.get(p, [])
        if len(a) > len(b):
            c["keys_missing_in_wlp"] += len(a) - len(b)
            ex["keys_missing_in_wlp"].append(p)
        if len(b) > len(a):
            c["keys_extra_in_wlp"] += len(b) - len(a)
            ex["keys_extra_in_wlp"].append(p)
        for ra, rb in zip(sorted(a, key=repr), sorted(b, key=repr)):
            if ra["lw"] != rb["lw"]:
                c["last_write_differs"] += 1
                ex["last_write_differs"].append(p)
            va = [tuple(x) for x in ra["values"]]
            vb = [tuple(x) for x in rb["values"]]
            if va != vb:
                c["values_differ"] += 1
                ex["values_differ"].append("%s: yarp %s / wlp %s" % (p, set(va) - set(vb), set(vb) - set(va)))
    return dict(c), {k: v[:3] for k, v in ex.items()}


EPOCH = datetime.datetime(1601, 1, 1)

# Published by regipy (MIT) in regipy_tests/validation/validation_tests/
# timezone_data_validation.py and timezone_data2_validation.py at commit
# c6de929, for its SYSTEM.xz sample (input/regipy/single/SYSTEM here).
REGIPY_SYSTEM_TZ = {
    "Bias": 300,
    "DaylightBias": 4294967236,
    "StandardBias": 0,
    "ActiveTimeBias": 240,
    "StandardStart": "00000b00010002000000000000000000",
    "DaylightStart": "00000300020002000000000000000000",
    "StandardName": "@tzres.dll,-112",
    "DaylightName": "@tzres.dll,-111",
    "DynamicDaylightTimeDisabled": 0,
    "last_write": "2012-03-11T07:00:00.000642",
}


def utf16z(b):
    """UTF-16LE text up to the first NUL code unit (what follows may be garbage)."""
    units = [b[i:i + 2] for i in range(0, len(b) - 1, 2)]
    end = units.index(b"\x00\x00") if b"\x00\x00" in units else len(units)
    return b"".join(units[:end]).decode("utf-16-le", "replace")


def offset(minutes_east):
    sign = "-" if minutes_east < 0 else "+"
    m = abs(minutes_east)
    return "%s%02d:%02d" % (sign, m // 60, m % 60)


def check_time_zone(inp, m, problems, report):
    tz = m.get("time_zone")
    if tz is None:
        problems.append("manifest has no time_zone")
        return
    for s in tz["sources"]:
        p = os.path.join(inp, *s["relative_path"].split("/"))
        try:
            hive = Registry.RegistryHive(open(p, "rb"))
        except Exception as e:
            # reported as not verified, never as a pass
            report["time_zone"][s["relative_path"]] = {
                "checked_against_yarp": False,
                "reason": "yarp cannot open the hive: %s: %s" % (type(e).__name__, e),
            }
            continue
        f = next(x for x in m["files"] if x["relative_path"] == s["relative_path"])
        logs = [os.path.join(inp, *l["relative_path"].split("/")) for l in f["registry"].get("logs", [])]
        if logs and hive.registry_file.baseblock.is_file_dirty:
            by = {os.path.splitext(l)[1].lower(): open(l, "rb") for l in logs}
            try:
                hive.recover_auto(by.get(".log"), by.get(".log1"), by.get(".log2"))
            except Exception:
                pass
        sel = hive.root_key().subkey("Select")
        cur = sel.value("Current").data() if sel is not None and sel.value("Current") is not None else None
        if cur != s.get("select_current"):
            problems.append("%s: Select\\Current yarp %r, WLP %r" % (s["relative_path"], cur, s.get("select_current")))
            continue
        k = hive.find_key("ControlSet%03d\\Control\\TimeZoneInformation" % cur)
        vals = {v.name(): v for v in k.values()}
        u32 = lambda n: struct.unpack("<I", vals[n].data_raw()[:4])[0]
        i32 = lambda n: struct.unpack("<i", vals[n].data_raw()[:4])[0]
        exp = {
            "utc_offset_standard": offset(-(i32("Bias") + i32("StandardBias"))),
            "time_zone_key_name": utf16z(vals["TimeZoneKeyName"].data_raw()) if "TimeZoneKeyName" in vals else None,
            "bias_minutes": i32("Bias"),
        }
        ds = vals["DaylightStart"].data_raw()
        if struct.unpack("<H", ds[2:4])[0] != 0:
            exp["utc_offset_daylight"] = offset(-(i32("Bias") + i32("DaylightBias")))
        else:
            exp["utc_offset_daylight"] = None
        got = s.get("settings") or {}
        for kk, vv in exp.items():
            if got.get(kk) != vv:
                problems.append("%s: time zone %s yarp-derived %r, WLP %r" % (s["relative_path"], kk, vv, got.get(kk)))
        lw = k.key_node.get_last_written_timestamp()
        if s["key_last_write"].get("filetime") != lw:
            problems.append("%s: TimeZoneInformation last write yarp %d, WLP %r" % (s["relative_path"], lw, s["key_last_write"]))
        raw = {v["name"]: v["data_hex"] for v in s["raw_values"]}
        for n, v in vals.items():
            if raw.get(n) != v.data_raw().hex():
                problems.append("%s: raw value %s differs from yarp" % (s["relative_path"], n))
        report["time_zone"][s["relative_path"]] = {"checked_against_yarp": True, **{kk: got.get(kk) for kk in exp}}
        if s["relative_path"].endswith("regipy/single/SYSTEM"):
            for n, want in REGIPY_SYSTEM_TZ.items():
                if n == "last_write":
                    t = s["key_last_write"]["value"]  # 2012-03-11T07:00:00.0006420Z
                    # regipy prints Python microseconds: compare to the microsecond
                    if t[:26] != want or not t.endswith("Z"):
                        problems.append("SYSTEM: last write %s, regipy publishes %s" % (t, want))
                    continue
                h = raw.get(n)
                if isinstance(want, int):
                    if h is None or int.from_bytes(bytes.fromhex(h), "little") != want:
                        problems.append("SYSTEM: %s %s, regipy publishes %r" % (n, h, want))
                elif n.endswith("Start"):
                    if h != want:
                        problems.append("SYSTEM: %s %s, regipy publishes %s" % (n, h, want))
                else:
                    if utf16z(bytes.fromhex(h)) != want:
                        problems.append("SYSTEM: %s differs from regipy's %r" % (n, want))
            report["time_zone"][s["relative_path"]]["checked_against_regipy_published_values"] = True


def main(root, out, expected_path, write_actual=None):
    inp = os.path.join(root, "input")
    m = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    expected = json.load(open(expected_path, encoding="utf-8"))
    got_all = wlp_keys(out)
    problems = []
    actual = {}
    report = {"hives": {}, "windows_recovered": {}, "time_zone": {}}
    for f in m["files"]:
        r = f.get("registry") or {}
        if r.get("role") != "hive":
            continue
        rel = f["relative_path"]
        logs = [os.path.join(inp, *l["relative_path"].split("/")) for l in r.get("logs", [])]
        ref, meta = yarp_keys(os.path.join(inp, *rel.split("/")), logs)
        diff, ex = compare(ref, got_all.get(rel, {}))
        actual[rel] = diff
        report["hives"][rel] = {
            "keys_yarp": sum(len(v) for v in ref.values()),
            "keys_wlp": sum(len(v) for v in got_all.get(rel, {}).values()),
            "wlp_log_replay": r.get("log_replay"),
            "yarp": meta,
            "differences": diff,
            "examples": ex,
        }
    # WLP's recovered hives against the hives Windows itself recovered
    for rel, refrel, label in (
        ("yarp/NewDirtyHive1/NewDirtyHive", "reference/yarp/NewDirtyHive1/RecoveredHive_Windows10", "windows10_recovered"),
        ("yarp/OldDirtyHive/OldDirtyHive", "reference/yarp/OldDirtyHive/RecoveredHive_Windows7", "windows7_recovered"),
    ):
        if rel not in got_all:
            problems.append("%s: not in WLP output" % rel)
            continue
        ref, meta = yarp_keys(os.path.join(root, *refrel.split("/")), [])
        diff, ex = compare(ref, got_all[rel])
        key = "%s vs %s" % (rel, label)
        actual[key] = diff
        report["windows_recovered"][key] = {"differences": diff, "examples": ex}
    for k in sorted(set(actual) | set(expected["hives"])):
        want = expected["hives"].get(k, {}).get("differences", {})
        if actual.get(k) is None:
            problems.append("%s: expected in the output but not found" % k)
        elif actual[k] != want:
            problems.append("%s: differences %s, expected %s" % (k, actual[k], want))
    check_time_zone(inp, m, problems, report)
    report["problems"] = problems
    report["ok"] = not problems
    print(json.dumps(report, indent=1, ensure_ascii=False, default=str))
    if write_actual:
        json.dump(actual, open(write_actual, "w", encoding="utf-8"), indent=1, sort_keys=True)
    return 0 if not problems else 1


if __name__ == "__main__":
    a = sys.argv[1:]
    w = None
    if "--write-actual" in a:
        i = a.index("--write-actual")
        w = a[i + 1]
        del a[i:i + 2]
    sys.exit(main(a[0], a[1], a[2], w))
