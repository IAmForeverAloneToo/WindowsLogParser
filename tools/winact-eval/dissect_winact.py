"""Check every value WLP wrote for Windows Timeline, push notification and
WebCache databases against Fox-IT's dissect readers (test tooling only; never
run or linked by WLP).

usage: python -I tools/winact-eval/dissect_winact.py <wlp out dir> <input root>
           [--expect expected.json]

WebCache: dissect.esedb (an independent ESE reader, as tools/srum-eval uses)
opens each database WLP read as `webcache` and walks every table, deleted
catalog and leaf entries skipped as ESE does. Row N of a table must be WLP's
row N (locator `row`), and every column value must equal the event body's:
integers, text, booleans and GUIDs as such, binary in hex, except HTTP
headers and a cookie's name and value, which are UTF-8 text (a trailing NUL
removed) when they decode. Each FILETIME column WLP times must give one event
at exactly its value when it is neither 0 (unset) nor 0x7FFFFFFFFFFFFFFF
(never), and a row with no such value one event with a missing time. A table
WLP does not time must have the manifest's row count.

SQLite (Timeline, notifications): dissect.database.sqlite3, a pure-Python
SQLite reader, reads the database file alone (no WAL): every row of
Activity, ActivityOperation, Notification and NotificationHandler must be a
WLP event in the views `file`, `file_and_wal` or `file_superseded_by_wal`
with every column equal (BLOBs: UTF-8 text in the text columns, hex
otherwise), and the other way round. The state with the WAL applied is read
with Python's sqlite3 module on a copy (SQLite itself, like WLP's bundled
SQLite: the same engine, so this checks WLP's reading of it, not SQLite's
WAL replay) and compared the same way with the views `file_and_wal` and
`wal`.
"""
import collections
import json
import math
import os
import shutil
import sqlite3
import sys
import tempfile
import uuid
from io import BytesIO

from dissect.database.sqlite3 import SQLite3
from dissect.esedb import EseDB
from dissect.esedb.c_esedb import JET_coltyp, TAG_FLAG
from dissect.esedb.record import Record

NEVER = 0x7FFFFFFFFFFFFFFF
OLD_VIEWS = {"file", "file_and_wal", "file_superseded_by_wal"}
WAL_VIEWS = {"file_and_wal", "wal"}
UTF8_COLUMNS = {"Payload", "ClipboardPayload", "OriginalPayload", "PatchFields"}
SQLITE_TABLES = {
    "windows_timeline": ["Activity", "ActivityOperation"],
    "windows_push_notifications": ["Notification", "NotificationHandler"],
}

# WebCache: table kind -> FILETIME columns WLP times (src/webcache.rs TABLE_KINDS)
TIMES = {
    "Containers": ["LastAccessTime", "LastScavengeTime"],
    "Container": ["SyncTime", "CreationTime", "ExpiryTime", "ModifiedTime", "AccessedTime", "PostCheckTime"],
    "CookieEntryEx": ["Expires", "LastModified"],
    "LeakFiles": ["CreationTime"],
    "Partitions": ["LastScavengeTime"],
    "PartitionsEx": ["LastScavengeTime"],
    "BlobEntry": ["ModifiedTime"],
    "AppCacheEntry": ["ExpiryTime", "ModifiedTime", "PostCheckTime"],
    "AppCacheEntryEx": ["ExpiryTime", "ModifiedTime", "PostCheckTime"],
    "AppCache": ["AccessTime"],
    "AppCacheEx": ["AccessTime"],
    "DependencyEntry": ["ModifiedTime"],
    "DependencyEntryEx": ["ModifiedTime"],
    "HstsEntryEx": ["Expires", "LastTimeUsed"],
}
NUMBERED = {"Container", "CookieEntryEx", "BlobEntry", "AppCacheEntry", "AppCacheEntryEx", "AppCache",
            "AppCacheEx", "DependencyEntry", "DependencyEntryEx", "HstsEntryEx"}


def table_kind(name):
    stem, _, num = name.rpartition("_")
    if stem and num.isdigit():
        k = next((k for k in TIMES if k.lower() == stem.lower() and k in NUMBERED), None)
        return k
    return next((k for k in TIMES if k.lower() == name.lower() and k not in NUMBERED), None)


def ese_expected(col, v, kind, out):
    """A dissect.esedb value as WLP writes it (src/webcache.rs column_value)."""
    name = col.name
    if v is None:
        out[name] = None
        return
    t = col.type
    if isinstance(v, (bytes, bytearray)) and (
            name in ("RequestHeaders", "ResponseHeaders") or (kind == "CookieEntryEx" and name in ("Name", "Value"))):
        try:
            out[name] = bytes(v).decode("utf-8").rstrip("\0")
        except UnicodeDecodeError:
            out[name] = bytes(v).hex()
            out[f"{name}_not_utf8"] = True
        return
    if t == JET_coltyp.Bit:
        out[name] = bool(v)
    elif t in (JET_coltyp.IEEESingle, JET_coltyp.IEEEDouble):
        f = float(v)
        out[name] = f if math.isfinite(f) else repr(f)
    elif t == JET_coltyp.GUID:
        out[name] = "{" + str(uuid.UUID(v) if isinstance(v, str) else uuid.UUID(bytes_le=bytes(v))).upper() + "}"
    elif isinstance(v, (bytes, bytearray)):
        out[name] = bytes(v).hex()
    elif isinstance(v, list):
        out[name] = [x.hex() if isinstance(x, (bytes, bytearray)) else x for x in v]
    else:
        out[name] = v


def ese_rows(table):
    for node in table.root.iter_leaf_nodes():
        if node.tag.flags & TAG_FLAG.Deleted:
            continue
        yield Record(table, node)


def check_webcache(rel, f, path, events, cats, problems):
    db = EseDB(open(path, "rb"))
    tables = {t["name"]: t for t in f["details"]["webcache"]["tables"]}
    for t in db.tables():
        name = t.name
        if name.startswith("MSys"):
            continue
        if t.record is not None and t.record._node.tag.flags & TAG_FLAG.Deleted:
            cats["webcache: deleted catalog entries skipped"] += 1
            continue
        info = tables.get(name)
        if info is None:
            problems.append(f"{rel}: table {name} not in the manifest")
            continue
        kind = table_kind(name)
        if kind is None:
            n = sum(1 for _ in ese_rows(t))
            if n != info["rows"]:
                problems.append(f"{rel} {name}: {n} rows, manifest {info['rows']}")
            cats["webcache: untimed table, row count equal"] += 1
            continue
        cols = {c.name: c for c in t.columns}
        n = 0
        for r in ese_rows(t):
            evs = events.pop((rel, name, n), [])
            n += 1
            if not evs:
                problems.append(f"{rel} {name} row {n - 1}: no WLP event")
                continue
            want = {}
            for c in t.columns:
                ese_expected(c, r.get(c.name), kind, want)
            times = []
            for col in TIMES[kind]:
                c = cols.get(col)
                if c is None or c.type != JET_coltyp.LongLong:
                    continue
                v = r.get(col)
                if v is None:
                    continue
                if v not in (0, NEVER):
                    times.append((col, v))
            bad = []
            for ev in evs:
                got = {k: x for k, x in ev["webcache"]["columns"].items() if not k.endswith("_utc")}
                if got != want:
                    diff = sorted(k for k in set(got) | set(want) if got.get(k, "<absent>") != want.get(k, "<absent>"))
                    bad.append(f"columns differ: {diff[:5]}")
                    break
            if times:
                got_t = sorted((ev["webcache"]["event"], ev["time"]["filetime"]) for ev in evs)
                if got_t != sorted(times):
                    bad.append(f"times {got_t} vs {sorted(times)}")
            elif len(evs) != 1 or evs[0]["time"]["status"] != "missing":
                bad.append("a row with no time set must give one event with a missing time")
            if bad:
                problems.append(f"{rel} {name} row {n - 1}: {bad}")
                cats["webcache: row differs"] += 1
            else:
                cats["webcache: row, every value and time equal"] += 1
                cats["webcache: events checked"] += len(evs)
        if n != info["rows"]:
            problems.append(f"{rel} {name}: dissect {n} rows, manifest {info['rows']}")


def unquote(name):
    if len(name) >= 2 and (name[0], name[-1]) in (("[", "]"), ('"', '"'), ("`", "`")):
        return name[1:-1]
    return name


def sql_expected(col, v):
    if isinstance(v, (bytes, bytearray, memoryview)):
        b = bytes(v)
        if col in UTF8_COLUMNS:
            try:
                return {col: b.decode("utf-8")}
            except UnicodeDecodeError:
                return {col: b.hex(), f"{col}_not_utf8": True}
        return {col: b.hex()}
    if isinstance(v, float) and not math.isfinite(v):
        return {col: None}
    return {col: v}


def compare_rows(rel, table, rows, events, views, art, label, cats, problems):
    """rows: rowid -> {column: value}; events: (rel, table, rowid) -> [events]."""
    seen = set()
    for rowid, values in rows.items():
        evs = [e for e in events.get((rel, table, rowid), []) if e["locator"]["view"] in views]
        if not evs:
            problems.append(f"{rel} {label} {table} rowid {rowid}: no WLP event")
            cats[f"{art} {label}: row with no WLP event"] += 1
            continue
        seen.add(rowid)
        want = {}
        for c, v in values.items():
            want.update(sql_expected(c, v))
        bad = None
        for e in evs:
            b = e[art]
            for k, x in want.items():
                if b.get(k, "<absent>") != x:
                    bad = f"{k}: {str(b.get(k, '<absent>'))[:60]!r} vs {str(x)[:60]!r}"
                    break
            if bad:
                break
        if bad:
            problems.append(f"{rel} {label} {table} rowid {rowid}: {bad}")
            cats[f"{art} {label}: row differs"] += 1
        else:
            cats[f"{art} {label}: row, every column equal"] += 1
            cats[f"{art} {label}: events checked"] += len(evs)
    for (r, t, rowid), evs in events.items():
        if r == rel and t == table and rowid not in seen and any(e["locator"]["view"] in views for e in evs):
            problems.append(f"{rel} {label} {table} rowid {rowid}: WLP event, no row")
            cats[f"{art} {label}: WLP event with no row"] += 1


def main(argv):
    out, root = argv[1], argv[2]
    expect = argv[argv.index("--expect") + 1] if "--expect" in argv else None
    manifest = json.load(open(os.path.join(out, "manifest.json")))
    files = {f["relative_path"]: f for f in manifest["files"]}
    ese_events = collections.defaultdict(list)
    sql_events = collections.defaultdict(list)
    for line in open(os.path.join(out, "timeline.jsonl"), encoding="utf-8"):
        v = json.loads(line)
        a = v["source"]["artifact"]
        loc = v["locator"]
        if a == "webcache":
            ese_events[(v["source"]["relative_path"], loc["table"], loc["row"])].append(v)
        elif a in SQLITE_TABLES:
            sql_events[(v["source"]["relative_path"], loc["table"], loc["rowid"])].append(v)
    cats = collections.Counter()
    problems = []
    for rel, f in sorted(files.items()):
        a = f.get("artifact")
        path = os.path.join(root, rel)
        if a == "webcache":
            check_webcache(rel, f, path, ese_events, cats, problems)
            continue
        if a not in SQLITE_TABLES:
            continue
        # the file alone: dissect, given the bytes only, so it finds no WAL
        db = SQLite3(BytesIO(open(path, "rb").read()))
        for table in SQLITE_TABLES[a]:
            t = db.table(table)
            rows = {}
            if t is not None:
                for r in t.rows():
                    # dissect keeps a column name's SQL quoting ([Id], "Order")
                    rows[r._cell.key] = {unquote(c.name): r.get(c.name) for c in t.columns}
            compare_rows(rel, table, rows, sql_events, OLD_VIEWS, a, "file alone", cats, problems)
        # with the WAL applied, when WLP applied one
        if not any(e["locator"]["view"] in WAL_VIEWS for (r, _, _), evs in sql_events.items() if r == rel for e in evs):
            continue
        with tempfile.TemporaryDirectory() as d:
            dst = os.path.join(d, "db")
            shutil.copyfile(path, dst)
            shutil.copyfile(path + "-wal", dst + "-wal")
            con = sqlite3.connect(dst)
            con.row_factory = sqlite3.Row
            for table in SQLITE_TABLES[a]:
                try:
                    cur = con.execute(f'SELECT rowid AS "__rowid", * FROM "{table}"')
                except sqlite3.OperationalError:
                    continue
                rows = {}
                for r in cur:
                    rows[r["__rowid"]] = {k: r[k] for k in r.keys() if k != "__rowid"}
                compare_rows(rel, table, rows, sql_events, WAL_VIEWS, a, "with WAL", cats, problems)
            con.close()
    for k, evs in ese_events.items():
        problems.append(f"WLP webcache event with no dissect row: {k}")
        cats["webcache: WLP event with no row"] += len(evs)
    for k, n in sorted(cats.items()):
        print(f"{n:7d}  {k}")
    for p in problems[:40]:
        print("  ", p)
    if expect:
        e = json.load(open(expect))
        want = e["categories"]
        known = {k["problem"] for k in e.get("known_differences", [])}
        unknown = [p for p in problems if p not in known]
        missing = known - set(problems)
        if want != dict(cats) or unknown or missing:
            for k in sorted(set(want) | set(cats)):
                if want.get(k) != cats.get(k):
                    print(f"MISMATCH {k}: expected {want.get(k)}, got {cats.get(k)}")
            for p in unknown:
                print(f"UNEXPECTED {p}")
            for p in missing:
                print(f"EXPECTED BUT NOT SEEN {p}")
            return 1
        print(f"counts equal the expected ones; {len(known)} known difference(s), each explained in {expect}")
        return 0
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
