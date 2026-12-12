"""Compare WLP's Windows Timeline, push notification and WebCache events with
Plaso's sqlite/windows_timeline, sqlite/windows_push_notification and
esedb/msie_webcache plugins on the same files (test tooling only; Plaso is a
reference, never run or linked by WLP).

usage: python -I tools/winact-eval/plaso_winact.py <wlp out dir> <plaso json_line> <input root>
           [--expect expected.json] [--report out.json]

<plaso json_line> is `psort -a -o json_line` output of `log2timeline --parsers
sqlite/windows_timeline,sqlite/windows_push_notification,esedb/msie_webcache`
over <input root>, the directory WLP read.

Plaso reads a SQLite database twice when a `-wal` file is beside it: the file
alone (events under the database's path) and the file with the WAL applied
(events under the `-wal` path; plaso/parsers/sqlite.py ParseFileEntry). The
first is joined to WLP's events in the views `file`, `file_and_wal` and
`file_superseded_by_wal`, the second to `file_and_wal` and `wal` (or `file`
when WLP found no committed WAL frame to apply).

Plaso writes no row id, so each Plaso event is joined to an unused WLP event
of the same file, table kind and time, whose values all equal Plaso's; when
there are candidates but none is equal, the pair is counted "value differs".
WebCache events carry their ids (EntryId, ContainerId, LeakId, TableId,
CookieHash) and are joined by them. Every event on either side is counted
once in exactly one "outcome:" category; "note:" categories count how a pair
was compared and can overlap. With --expect the counts must equal the
recorded ones.
"""
import collections
import json
import os
import sys

DIFF_US = 11644473600 * 1000000  # 1601 to 1970 in microseconds
OLD_VIEWS = {"file", "file_and_wal", "file_superseded_by_wal"}
WAL_VIEWS = {"file_and_wal", "wal"}

# Plaso time description -> WLP column, per Plaso data type
WEBCACHE_TIMES = {
    "msie:webcache:containers": {"Last Access Time": "LastAccessTime", "Last Scavenge Time": "LastScavengeTime"},
    "msie:webcache:container": {
        "Last Access Time": "AccessedTime", "Creation Time": "CreationTime",
        "Expiration Time": "ExpiryTime", "Content Modification Time": "ModifiedTime",
        "Post Check Time": "PostCheckTime", "Synchronization Time": "SyncTime",
    },
    "msie:webcache:cookie": {"Expiration Time": "Expires", "Modification Time": "LastModified"},
    "msie:webcache:leak_file": {"Creation Time": "CreationTime"},
    "msie:webcache:partitions": {"Last Scavenge Time": "LastScavengeTime"},
}
WEBCACHE_RECORD = {
    "msie:webcache:containers": "containers",
    "msie:webcache:container": "container_entry",
    "msie:webcache:cookie": "cookie",
    "msie:webcache:leak_file": "leak_file",
    "msie:webcache:partitions": "partition",
}
# Plaso reads Container_N only for these names (or MSHist*), and skips these
SUPPORTED_CONTAINERS = {"BackgroundTransferApi", "Content", "Cookies", "DOMStore", "History", "iedownload"}
IGNORED_CONTAINERS = {"MicrosoftEdge_DNTException", "MicrosoftEdge_EmieSiteList", "MicrosoftEdge_EmieUserList"}


def plaso_filetime(p):
    dt = p["date_time"]
    if dt.get("__class_name__") == "Filetime":
        return dt["timestamp"]
    return None


def plaso_package_identifier(appid_text):
    """Plaso's windows_timeline ParseGenericRow, on WLP's AppId text."""
    try:
        entries = json.loads(appid_text)
    except (TypeError, ValueError):
        return "<AppId not JSON>"
    package_identifier = None
    for location in ["packageId", "x_exe_path", "windows_win32", "windows_universal", "alternateId"]:
        for entry in entries:
            if entry["platform"] == location and entry["application"] != "":
                package_identifier = entry["application"]
                break
        if package_identifier is None:
            break
    return package_identifier


def payload(b):
    try:
        return json.loads(b.get("Payload") or "")
    except ValueError:
        return None


class Side:
    """WLP events available to one Plaso pass over a file."""

    def __init__(self):
        self.events = collections.defaultdict(list)  # key -> [(id, event)]
        self.used = set()


def main(argv):
    out, plaso_path, root = argv[1], argv[2], os.path.realpath(argv[3])
    expect = argv[argv.index("--expect") + 1] if "--expect" in argv else None
    report = argv[argv.index("--report") + 1] if "--report" in argv else None
    manifest = json.load(open(os.path.join(out, "manifest.json")))
    files = {f["relative_path"]: f for f in manifest["files"]}
    cats = collections.Counter()
    problems = []
    wlp = []
    has_wal_view = set()
    for line in open(os.path.join(out, "timeline.jsonl"), encoding="utf-8"):
        v = json.loads(line)
        a = v["source"]["artifact"]
        if a in ("windows_timeline", "windows_push_notifications", "webcache"):
            v["_id"] = len(wlp)
            wlp.append(v)
            if v["locator"].get("view") in ("wal", "file_and_wal"):
                has_wal_view.add(v["source"]["relative_path"])
    by_id = {v["_id"]: v for v in wlp}

    def views_for(rel, wal):
        if not wal:
            return OLD_VIEWS
        return WAL_VIEWS if rel in has_wal_view else {"file"}

    # ---- index WLP events by join key, per pass ----
    sqlite_key = {}  # (rel, wal pass) -> Side
    webcache_idx = collections.defaultdict(list)
    for v in wlp:
        a = v["source"]["artifact"]
        rel = v["source"]["relative_path"]
        if a == "webcache":
            b = v["webcache"]
            c = b["columns"]
            rec = b["record"]
            ident = {
                "containers": lambda: ("Containers", c.get("ContainerId")),
                "container_entry": lambda: (c.get("ContainerId"), c.get("EntryId")),
                "cookie": lambda: (c.get("EntryId"), c.get("CookieHash")),
                "leak_file": lambda: (c.get("LeakId"),),
                "partition": lambda: (c.get("TableId"),),
            }.get(rec)
            if ident is None:
                continue
            webcache_idx[(rel, rec) + ident()].append(v)
            continue
        b = v[a]
        view = v["locator"]["view"]
        for wal in (False, True):
            if view in views_for(rel, wal):
                s = sqlite_key.setdefault((rel, wal), Side())
                s.events[(b["record"], v["time"]["filetime"], b["kind"])].append(v["_id"])

    plaso_seen = set()  # WLP ids joined, per pass: (id, rel, wal)
    for line in open(plaso_path, encoding="utf-8"):
        p = json.loads(line)
        loc = os.path.relpath(p["pathspec"]["location"], root).replace(os.sep, "/")
        dtype = p["data_type"]
        wal = loc.endswith("-wal")
        rel = loc[:-4] if wal else loc
        if dtype.startswith("msie:webcache"):
            join_webcache(p, rel, dtype, webcache_idx, cats, problems, plaso_seen)
            continue
        side = sqlite_key.get((rel, wal))
        tag = "with WAL" if wal else "file alone"
        if side is None:
            cats[f"outcome: plaso only ({dtype}, {tag}, WLP has no event for that pass)"] += 1
            problems.append(f"Plaso event with no WLP pass: {loc} {dtype}")
            continue
        if dtype.startswith("windows:timeline"):
            join_timeline(p, rel, wal, side, by_id, cats, problems, plaso_seen)
        elif dtype.startswith("windows:push_notification"):
            join_notification(p, rel, wal, side, by_id, cats, problems, plaso_seen)
        else:
            cats[f"outcome: plaso event of another kind ({dtype})"] += 1

    # passes in which Plaso's generic Timeline query met a Payload that is
    # not JSON: Plaso's SQLite plugin interface stops the query at the first
    # row its callback cannot parse (sqlite_plugins/interface.py, "TODO:
    # consider removing return"), so no later row of that query is reported
    bad_pass = set()
    for v in wlp:
        b = v.get("windows_timeline")
        if b and b["kind"] == "activity_started" and payload(b) is None \
                and "UserEngaged" not in (b.get("Payload") or ""):
            for wal in (False, True):
                if v["locator"]["view"] in views_for(v["source"]["relative_path"], wal):
                    bad_pass.add((v["source"]["relative_path"], wal))

    # wpndatabase files whose NotificationHandler has no ContainerSid (an
    # older schema): Plaso's plugin requires the column, so it reads none
    old_wpn = {v["source"]["relative_path"] for v in wlp
               if v.get("windows_push_notifications", {}).get("record") == "notification_handler"
               and "ContainerSid" not in v["windows_push_notifications"]}

    # ---- WLP events no Plaso event was joined to ----
    for v in wlp:
        a = v["source"]["artifact"]
        rel = v["source"]["relative_path"]
        if a == "webcache":
            if (v["_id"], rel, False) not in plaso_seen:
                cats["outcome: WLP only (webcache): " + webcache_reason(v, files)] += 1
            continue
        b = v[a]
        view = v["locator"]["view"]
        for wal in (False, True):
            if view not in views_for(rel, wal):
                continue
            if not os.path.exists(os.path.join(root, rel + "-wal")) and wal:
                continue
            if (v["_id"], rel, wal) in plaso_seen:
                continue
            tag = "with WAL" if wal else "file alone"
            cats[f"outcome: WLP only ({a}, {tag}): " + sqlite_reason(a, v, b, rel, wal, bad_pass, old_wpn)] += 1

    result = {"categories": dict(sorted(cats.items())), "problems": problems[:200]}
    if report:
        json.dump(result, open(report, "w"), indent=1, sort_keys=True)
    for k, n in sorted(cats.items()):
        print(f"{n:7d}  {k}")
    for pr in problems[:40]:
        print("  ", pr)
    if expect:
        want = json.load(open(expect))["categories"]
        if want != dict(cats):
            for k in sorted(set(want) | set(cats)):
                if want.get(k) != cats.get(k):
                    print(f"MISMATCH {k}: expected {want.get(k)}, got {cats.get(k)}")
            return 1
        print("counts equal the expected ones")
    return 1 if problems else 0


# ------------------------------------------------------------- timeline --

def join_timeline(p, rel, wal, side, by_id, cats, problems, seen):
    dt = p["date_time"]
    tag = "with WAL" if wal else "file alone"
    if dt.get("__class_name__") != "PosixTime":
        cats[f"outcome: plaso only (timeline, {tag}, time {dt.get('__class_name__')})"] += 1
        problems.append(f"Timeline: Plaso time not PosixTime: {rel} {dt}")
        return
    ft = dt["timestamp"] * 10_000_000 + DIFF_US * 10
    cands = side.events.get(("activity", ft, "activity_started"), [])
    best, diffs = None, None
    for i in cands:
        if (i, rel, wal) in seen:
            continue
        b = by_id[i]["windows_timeline"]
        pay = payload(b) or {}
        d = []
        if b.get("StartTime") != dt["timestamp"]:
            d.append("StartTime")
        if p["data_type"] == "windows:timeline:generic":
            name = pay.get("appDisplayName") or pay.get("displayText")
            if p.get("application_display_name") != name:
                d.append(f"application_display_name {p.get('application_display_name')!r} vs {name!r}")
            if p.get("description") != pay.get("description"):
                d.append("description")
            if p.get("package_identifier") != plaso_package_identifier(b.get("AppId")):
                d.append(f"package_identifier {p.get('package_identifier')!r}")
        else:
            dur = pay.get("activeDurationSeconds")
            if p.get("active_duration_seconds") != (int(dur) if dur is not None else None):
                d.append("active_duration_seconds")
            if p.get("reporting_app") != pay.get("reportingApp"):
                d.append("reporting_app")
            names = [x.get("PackageName") for x in b.get("PackageIds") or [] if x.get("Platform") == "packageid"]
            if p.get("package_identifier") not in names:
                d.append(f"package_identifier {p.get('package_identifier')!r} not in {names}")
        if not d:
            best = i
            break
        if diffs is None:
            diffs = d
    if best is None:
        if cands:
            cats[f"outcome: joined, value differs (timeline, {tag})"] += 1
            problems.append(f"Timeline {rel} {tag} {dt['timestamp']}: {diffs}")
        else:
            cats[f"outcome: plaso only (timeline, {tag})"] += 1
            problems.append(f"Timeline Plaso event with no WLP event: {rel} {tag} {dt['timestamp']}")
        return
    seen.add((best, rel, wal))
    cats[f"outcome: joined, every value equal (timeline {p['data_type'].split(':')[-1]}, {tag})"] += 1
    b = by_id[best]["windows_timeline"]
    if p["data_type"] == "windows:timeline:generic" and p.get("package_identifier") != b.get("application"):
        cats["note: Plaso's package_identifier differs from WLP's application (Plaso's location loop stops after packageId only when it is absent; WxTCmd's rule is WLP's)"] += 1


def sqlite_reason(a, v, b, rel, wal, bad_pass, old_wpn):
    if a == "windows_timeline":
        if b["record"] != "activity":
            return f"{b['record']} table (Plaso reads only Activity)"
        if b["kind"] != "activity_started":
            return f"{b['kind']} (Plaso places an Activity only at StartTime)"
        pay = payload(b)
        if pay is None:
            return "Payload is not JSON (Plaso: warning 'unable to parse row', and the query stops there)"
        if "UserEngaged" in (b.get("Payload") or ""):
            if not any(x.get("Platform") == "packageid" for x in b.get("PackageIds") or []):
                return "UserEngaged activity with no Activity_PackageId row of Platform 'packageid' (Plaso's inner join drops it)"
        if (rel, wal) in bad_pass:
            return "generic activity after a row whose Payload is not JSON (Plaso stopped that query there)"
        return "activity Plaso did not report"
    if a == "windows_push_notifications":
        if rel in old_wpn:
            return "database whose NotificationHandler has no ContainerSid column, which Plaso's plugin requires (it reads none of the file)"
        if v["time"]["status"] == "missing":
            return f"{b['record']} with no time"
        return f"{b['kind']} Plaso did not report"
    return "?"


# -------------------------------------------------------- notifications --

def join_notification(p, rel, wal, side, by_id, cats, problems, seen):
    tag = "with WAL" if wal else "file alone"
    dt = p["date_time"]
    desc = p.get("timestamp_desc")
    if p["data_type"].endswith(":notification"):
        record = "notification"
        kind = {"Arrival Time": "notification_arrived", "Expiration Time": "notification_expires"}.get(desc)
    else:
        record = "notification_handler"
        kind = {"Creation Time": "handler_created", "Modification Time": "handler_modified"}.get(desc)
    cls = dt.get("__class_name__")
    if cls == "NotSet":
        # Plaso's dfdatetime reads a FILETIME of 0 as "Not set" and still
        # writes the event; WLP writes no event for it, and the row's other
        # event (already joined) carries the 0
        col = {"Arrival Time": "ArrivalTime", "Expiration Time": "ExpiryTime"}.get(desc)
        for k, ids in side.events.items():
            if k[0] != record:
                continue
            for i in ids:
                b = by_id[i]["windows_push_notifications"]
                if b.get(col) == 0 and p.get("handler_identifier") == b.get("HandlerPrimaryId") \
                        and p.get("payload") == (b.get("Payload") if (b.get("PayloadType") or "").lower() == "xml" else None):
                    cats[f"outcome: plaso 'Not set' for a {col} of 0 (WLP: no event; the row's other event carries the 0)"] += 1
                    return
        cats[f"outcome: plaso only (notifications {record} 'Not set', {tag})"] += 1
        problems.append(f"Notification 'Not set' with no WLP row of {col} 0: {rel} {tag}")
        return
    elif cls == "Filetime":
        keys = [(record, dt["timestamp"], kind)]
    elif cls == "TimeElements":
        import datetime
        y, mo, d, h, mi, s = dt["time_elements_tuple"]
        us = int((datetime.datetime(y, mo, d, h, mi, s) - datetime.datetime(1601, 1, 1)).total_seconds()) * 10_000_000
        keys = [(record, us, kind)]
    else:
        cats[f"outcome: plaso only (notifications, {tag}, time {cls})"] += 1
        return
    cands = [i for k in keys for i in side.events.get(k, [])]
    best, diffs = None, None
    for i in cands:
        if (i, rel, wal) in seen:
            continue
        b = by_id[i]["windows_push_notifications"]
        d = []
        if record == "notification":
            if p.get("handler_identifier") != b.get("HandlerPrimaryId"):
                d.append("handler_identifier")
            if p.get("notification_type") != b.get("Type"):
                d.append("notification_type")
            want = b.get("Payload") if (b.get("PayloadType") or "").lower() == "xml" else None
            if p.get("payload") != want:
                d.append("payload")
        else:
            if p.get("identifier") != b.get("PrimaryId"):
                d.append("identifier")
            if p.get("handler_type") != b.get("HandlerType"):
                d.append("handler_type")
            if p.get("service_identifier") != b.get("WNSId"):
                d.append(f"service_identifier {p.get('service_identifier')!r} vs WNSId {b.get('WNSId')!r}")
        if not d:
            best = i
            break
        if diffs is None:
            diffs = d
    if best is None:
        if cands:
            cats[f"outcome: joined, value differs (notifications {record}, {tag})"] += 1
            problems.append(f"Notification {rel} {tag} {desc}: {diffs}")
        else:
            cats[f"outcome: plaso only (notifications {record} {desc}, {tag})"] += 1
            problems.append(f"Notification Plaso event with no WLP event: {rel} {tag} {desc} {dt}")
        return
    seen.add((best, rel, wal))
    cats[f"outcome: joined, every value equal (notifications {record}, {tag})"] += 1
    if cls == "TimeElements":
        cats["note: handler time is SQLite text, both read it as UTC"] += 1
    if cls == "NotSet":
        cats["note: no time set (Plaso 'Not set', WLP a missing time)"] += 1


# ------------------------------------------------------------- webcache --

def join_webcache(p, rel, dtype, idx, cats, problems, seen):
    rec = WEBCACHE_RECORD[dtype]
    ident = {
        "containers": ("Containers", p.get("container_identifier")),
        "container_entry": (p.get("container_identifier"), p.get("entry_identifier")),
        "cookie": (p.get("entry_identifier"), p.get("cookie_hash")),
        "leak_file": (p.get("leak_identifier"),),
        "partition": (p.get("table_identifier"),),
    }[rec]
    cands = idx.get((rel, rec) + ident, [])
    dt = p["date_time"]
    cls = dt.get("__class_name__")
    col = WEBCACHE_TIMES[dtype].get(p.get("timestamp_desc"))
    if cls == "Filetime":
        pick = [v for v in cands if v["webcache"]["event"] == col and v["time"]["filetime"] == dt["timestamp"]]
    elif cls == "SemanticTime" and dt.get("string") == "Infinite":
        pick = [v for v in cands if v["webcache"]["columns"].get(f"{col}_utc") == "never"]
    elif cls == "NotSet":
        pick = [v for v in cands if v["time"]["status"] == "missing"]
    else:
        pick = []
    pick = [v for v in pick if (v["_id"], rel, False) not in seen]
    if cls == "SemanticTime":
        # WLP writes no event for "never": the row's other events carry it
        if pick:
            cats[f"outcome: plaso 'Infinite' (WLP: no event, {col} recorded as never in the row's body)"] += 1
        else:
            cats["outcome: plaso only (webcache Infinite, no WLP row says never)"] += 1
            problems.append(f"WebCache Infinite with no WLP row: {rel} {rec} {ident} {col}")
        return
    if not pick:
        if cands:
            cats[f"outcome: joined, value differs (webcache {rec})"] += 1
            problems.append(f"WebCache {rel} {rec} {ident} {p.get('timestamp_desc')} {dt}: no WLP event at that time")
        else:
            cats[f"outcome: plaso only (webcache {rec})"] += 1
            problems.append(f"WebCache Plaso event with no WLP row: {rel} {rec} {ident}")
        return
    v = pick[0]
    b = v["webcache"]
    c = b["columns"]
    d = []
    checks = {
        "containers": [("name", c.get("Name")), ("directory", c.get("Directory")), ("set_identifier", c.get("SetId"))],
        "container_entry": [
            ("access_count", c.get("AccessCount")), ("cached_filename", c.get("Filename")),
            ("cached_file_size", c.get("FileSize")), ("cache_identifier", c.get("CacheId")),
            ("file_extension", c.get("FileExtension")), ("redirect_url", c.get("RedirectUrl")),
            ("synchronization_count", c.get("SyncCount")),
        ],
        "cookie": [("request_domain", c.get("RDomain")), ("flags", c.get("Flags")),
                   ("cookie_name", c.get("Name") if not c.get("Name_not_utf8") else None),
                   ("cookie_value", c.get("Value") if not c.get("Value_not_utf8") else None)],
        "leak_file": [("cached_filename", c.get("Filename"))],
        "partition": [("directory", c.get("Directory")), ("partition_identifier", c.get("PartitionId")),
                      ("partition_type", c.get("PartitionType"))],
    }[rec]
    for attr, want in checks:
        if p.get(attr) != want:
            d.append(f"{attr} {p.get(attr)!r} vs {want!r}")
    if rec == "container_entry":
        url = c.get("Url")
        if url and (ord(url[0]) < 0x20 or ord(url[0]) == 0x7F):
            url = None
            cats["note: URL starting with a control character (Plaso drops it, WLP keeps it)"] += 1
        if p.get("url") != url:
            d.append("url")
        for h in ("request_headers", "response_headers"):
            col_name = "RequestHeaders" if h == "request_headers" else "ResponseHeaders"
            raw = c.get(col_name)
            if c.get(f"{col_name}_not_utf8"):
                want = None
            elif raw:
                joined = "; ".join(x.strip() for x in raw.split("\r\n") if x)
                want = f"[{joined}]"
            else:
                want = None
            if p.get(h) != want:
                pv = p.get(h)
                # Plaso's value callbacks get record.get_value_data(), the
                # bytes in the record: for a long value its 4-byte id (read
                # as text) or 8-byte reference (not UTF-8: None), never the
                # long value (esedb_plugins/interface.py _GetRecordValues)
                if b.get("container_name") == "Content" and want and len(raw) > 8 and (
                        pv is None or (isinstance(pv, str) and len(pv) == 6)):
                    cats["note: Plaso's headers are the long value's in-record reference, not its data (dissect.database and pyesedb's long value read WLP's bytes)"] += 1
                    continue
                if b.get("container_name") != "Content" and p.get(h) is None and want is not None:
                    cats["note: headers Plaso converts only for Content containers (raw bytes otherwise)"] += 1
                    continue
                d.append(h)
    if rec == "cookie":
        raw = p.get("cookie_value_raw")
        if raw is not None and c.get("Value_not_utf8"):
            if raw != c.get("Value"):
                d.append("cookie_value_raw")
    if d:
        cats[f"outcome: joined, value differs (webcache {rec})"] += 1
        problems.append(f"WebCache {rel} {rec} {ident}: {d}")
    else:
        cats[f"outcome: joined, every value equal (webcache {rec})"] += 1
    seen.add((v["_id"], rel, False))
    if cls == "NotSet":
        cats["note: no time set (Plaso 'Not set', WLP a missing time)"] += 1


def webcache_reason(v, files):
    b = v["webcache"]
    rec = b["record"]
    if rec in ("blob_entry", "app_cache_entry", "app_cache", "dependency_entry", "hsts_entry"):
        return f"{rec} table (Plaso does not read it)"
    if rec == "container_entry":
        name = b.get("container_name") or ""
        if name in IGNORED_CONTAINERS:
            return f"container Plaso skips with a warning ({name})"
        if name not in SUPPORTED_CONTAINERS and not name.startswith("MSHist"):
            return "container whose name Plaso does not read (" + ("unnamed" if not name else "other names") + ")"
    if rec == "cookie":
        name = b.get("container_name") or ""
        if name in IGNORED_CONTAINERS:
            return f"cookies of a container Plaso skips with a warning ({name})"
        if b.get("container_id") is None or not name:
            return "cookie table with no Containers row (Plaso finds cookie tables only through Containers)"
    if v["time"]["status"] == "missing":
        return f"{rec} with no time set"
    return f"{rec} event Plaso did not report"


if __name__ == "__main__":
    sys.exit(main(sys.argv))
