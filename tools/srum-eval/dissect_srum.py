"""Check every SRUM event WLP wrote against Fox-IT's dissect.esedb, an
independent ESE reader (test tooling only; never run or linked by WLP).

usage: python -I tools/srum-eval/dissect_srum.py <wlp out dir> <input root> [--expect expected.json]

For every database WLP read as SRUM, dissect.esedb opens the same file and
walks every table (deleted catalog and leaf entries skipped, as ESE does).
For each provider table (AutoIncId, TimeStamp, AppId and UserId columns) row
N must be WLP's event at locator row N, and every column value must equal
the event's: AutoIncId, the TimeStamp OLE date (and its time, converted here
as .NET's DateTime.FromOADate does), AppId and UserId resolved here through
SruDbIdMapTable (IdType 3 a SID, any other UTF-16LE text without trailing
NULs), and every other column. A FILETIME column WLP times
(ConnectStartTime, EventTimestamp, StartTime, EndTime) must give one more
event at exactly that value when it is not zero. Every other table's row
count must equal the manifest's. Every WLP SRUM event must be checked.
"""
import collections
import json
import math
import os
import struct
import sys
import uuid

from dissect.esedb import EseDB
from dissect.esedb.c_esedb import JET_coltyp, TAG_FLAG
from dissect.esedb.record import Record

OLE_EPOCH = 109205 * 864000000000
FILETIME_COLS = {
    "{DD6636C4-8929-4683-974E-22C046A43763}": ["ConnectStartTime"],
    "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}": ["EventTimestamp"],
    "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT": ["EventTimestamp"],
    "{5C8CF1C7-7257-4F13-B223-970EF5939312}": ["EndTime"],
    "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}": ["StartTime", "EndTime"],
}
CORE = ("AutoIncId", "TimeStamp", "AppId", "UserId")


def ole_ticks(v):
    """.NET DateTime.DoubleDateToTicks, as FILETIME ticks (None: rejected)."""
    if not math.isfinite(v) or v == 0 or v >= 2958466.0 or v <= -657435.0:
        return None
    ms = int(v * 86400000.0 + (0.5 if v >= 0 else -0.5))
    if ms < 0:
        ms -= -((-ms) % 86400000) * 2  # C#'s % keeps the dividend's sign
    t = ms * 10000 + OLE_EPOCH
    return t if t >= 0 else None


def as_double(raw):
    return struct.unpack("<d", struct.pack("<q", raw))[0]


def sid(b):
    if len(b) < 8 or len(b) != 8 + 4 * b[1]:
        return None
    s = f"S-{b[0]}-{int.from_bytes(b[2:8], 'big')}"
    for i in range(b[1]):
        s += f"-{struct.unpack_from('<I', b, 8 + 4 * i)[0]}"
    return s


def text(b):
    if len(b) % 2:
        return None
    return b.decode("utf-16-le", "replace").rstrip("\0")


def ft_text(ticks):
    """FILETIME ticks as WLP writes UTC text (seven fractional digits, Z)."""
    import datetime
    d = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ticks // 10)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + "%06d%dZ" % (d.microsecond, ticks % 10)


def expected(col, v):
    """A dissect value as WLP writes it in an event body."""
    if v is None:
        return None
    if isinstance(v, list):
        return [expected(col, x) for x in v]
    t = col.type
    if t == JET_coltyp.Bit:
        return bool(v)
    if t in (JET_coltyp.IEEESingle, JET_coltyp.IEEEDouble):
        f = float(v)
        return f if math.isfinite(f) else repr(f)
    if t == JET_coltyp.DateTime:
        f = as_double(v)
        tk = ole_ticks(f)
        return {"ole_date": f if math.isfinite(f) else repr(f), "utc": None if tk is None else ft_text(tk)}
    if t == JET_coltyp.GUID:
        return "{" + str(uuid.UUID(v) if isinstance(v, str) else uuid.UUID(bytes_le=bytes(v))).upper() + "}"
    if isinstance(v, (bytes, bytearray)):
        return bytes(v).hex()
    return v


def rows(table):
    for node in table.root.iter_leaf_nodes():
        if node.tag.flags & TAG_FLAG.Deleted:
            continue
        yield Record(table, node)


def main(argv):
    out, root = argv[1], argv[2]
    expect = argv[argv.index("--expect") + 1] if "--expect" in argv else None
    manifest = json.load(open(os.path.join(out, "manifest.json")))
    dbs = {f["relative_path"]: f for f in manifest["files"] if f.get("artifact") == "srum"}
    events = collections.defaultdict(dict)
    for line in open(os.path.join(out, "timeline.jsonl"), encoding="utf-8"):
        v = json.loads(line)
        if v["source"]["artifact"] != "srum":
            continue
        loc = v["locator"]
        key = (loc["table"], loc["row"], v["srum"]["event"])
        if key in events[v["source"]["relative_path"]]:
            raise SystemExit(f"two WLP events for {key}")
        events[v["source"]["relative_path"]][key] = v
    cats = collections.Counter()
    problems = []
    checked = 0
    for rel, f in sorted(dbs.items()):
        db = EseDB(open(os.path.join(root, rel), "rb"))
        ids = {}
        for r in rows(db.table("SruDbIdMapTable")):
            idx = r.get("IdIndex")
            if idx in ids:
                continue
            blob, typ = r.get("IdBlob"), r.get("IdType")
            val = None if blob is None else (sid(blob) if typ == 3 else text(blob))
            ids[idx] = (typ, val)
        tables = {t["name"]: t for t in f["details"]["srum"]["tables"]}
        mine = events[rel]
        for t in db.tables():
            name = t.name
            if name.startswith("MSys") or name == "SruDbIdMapTable":
                continue
            # dissect's catalog keeps deleted catalog entries (a dropped
            # table of the same name); ESE does not
            if t.record is not None and t.record._node.tag.flags & TAG_FLAG.Deleted:
                cats["deleted catalog entries skipped"] += 1
                continue
            cols = {c.name: c for c in t.columns}
            info = tables.get(name)
            if info is None:
                problems.append(f"{rel}: table {name} not in the manifest")
                continue
            if not all(c in cols for c in CORE):
                n = sum(1 for _ in rows(t))
                if n != info["rows"]:
                    problems.append(f"{rel} {name}: {n} rows, manifest {info['rows']}")
                cats["other tables: row count equal"] += 1
                continue
            n = 0
            for r in rows(t):
                ev = mine.get((name, n, "recorded"))
                if ev is None:
                    problems.append(f"{rel} {name} row {n}: no WLP event")
                    n += 1
                    continue
                checked += 1
                s = ev["srum"]
                bad = []
                if r.get("AutoIncId") != s["auto_inc_id"]:
                    bad.append("AutoIncId")
                ts = r.get("TimeStamp")
                if ts is None:
                    if ev["time"]["status"] != "missing":
                        bad.append("TimeStamp null")
                else:
                    f64 = as_double(ts)
                    if s["recorded"]["ole_date"] != f64:
                        bad.append(f"OLE date {f64} vs {s['recorded']['ole_date']}")
                    if ev["time"]["filetime"] != ole_ticks(f64):
                        bad.append(f"time {ev['time']['filetime']} vs {ole_ticks(f64)}")
                for col, wid, wval in (("AppId", "app_id", "app"), ("UserId", "user_id", "user_sid")):
                    i = r.get(col)
                    if i != s[wid]:
                        bad.append(col)
                    typ, val = ids.get(i, (None, None))
                    if val != s[wval]:
                        bad.append(f"{col} resolves to {val!r}, WLP {s[wval]!r}")
                    if wid == "app_id" and typ != s["app_id_type"]:
                        bad.append("app IdType")
                for c in t.columns:
                    if c.name in CORE:
                        continue
                    want = expected(c, r.get(c.name))
                    got = s["columns"].get(c.name, "<absent>")
                    if isinstance(want, dict):
                        cats["other DateTime columns checked"] += 1
                    if want != got:
                        bad.append(f"{c.name} {want!r} vs {got!r}")
                for col in FILETIME_COLS.get(name, []):
                    c = cols.get(col)
                    if c is None or c.type != JET_coltyp.LongLong:
                        continue
                    raw = r.get(col)
                    fev = mine.get((name, n, col))
                    if not raw:
                        if fev is not None:
                            bad.append(f"{col} is {raw!r} but WLP wrote an event")
                        continue
                    if fev is None:
                        bad.append(f"{col} {raw}: no WLP event")
                        continue
                    checked += 1
                    t_ = fev["time"]
                    if t_["status"] == "valid":
                        ok = t_["filetime"] == raw
                    else:
                        ok = t_["raw"] == str(raw & 0xFFFFFFFFFFFFFFFF)
                        cats[f"{col}: not a usable FILETIME, raw value kept"] += 1
                    if not ok:
                        bad.append(f"{col} {raw} vs {t_}")
                    else:
                        cats[f"{col}: FILETIME event equal"] += 1
                if bad:
                    problems.append(f"{rel} {name} row {n}: " + "; ".join(bad))
                    cats["provider rows: value differs"] += 1
                else:
                    cats["provider rows: every value equal"] += 1
                n += 1
            if n != info["rows"]:
                problems.append(f"{rel} {name}: dissect {n} rows, manifest {info['rows']}")
    total = sum(len(m) for r, m in events.items() if r in dbs)
    if checked != total:
        problems.append(f"{total} WLP SRUM events, {checked} checked")
    cats["WLP SRUM events"] = total
    cats["databases"] = len(dbs)
    result = dict(sorted(cats.items()))
    print(json.dumps(result, indent=1))
    for p in problems[:50]:
        print("PROBLEM", p, file=sys.stderr)
    ok = not problems
    if expect and json.load(open(expect)) != result:
        print(f"counts differ from {expect}", file=sys.stderr)
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
