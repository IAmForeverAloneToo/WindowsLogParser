"""Write synthetic Windows Timeline and push notification databases, and
damaged copies of a public WebCache database, plus what WLP must write for
them (test tooling; the SQLite databases are made here with Python's own
sqlite3 module, not by WLP).

usage:
  python -I tools/winact-eval/make_synthetic.py make <out dir> <ActivitiesCache.db> <wpndatabase.db> <WebCacheV01.dat>
  python -I tools/winact-eval/make_synthetic.py check <out dir> <wlp out dir>

The three inputs are pinned public samples (tests/fixtures/winact-samples.lock):
the Windows 10 ActivitiesCache.db and the Windows 11 wpndatabase.db of
AndrewRathbun/DFIRArtifactMuseum, and Plaso's test_data/WebCacheV01.dat. The
two SQLite databases lend only their schema: `make` copies every CREATE TABLE
statement from them into new, empty databases and writes rows that cover what
the samples lack (ActivityOperation rows, every Timeline time column, a
Payload that is not JSON and one that is not UTF-8, clipboard text,
NotificationData, an out-of-range time, a handler time that is not a date,
and a record with no time at all).

The WebCache database is copied four ways: unchanged, with 64 bytes in the
middle of leaf page 379 (a page of Container_21, the cache of the sample's
history) overwritten so that its checksum fails, cut to its first 200 pages,
and a file named WebCacheV01.dat that is not an ESE database; a lone V01.log
with no database beside it completes the set.

`make` writes the tree under <out dir>/input and the expected events to
<out dir>/truth.json. `check` compares WLP's output with it:
  - every expected Timeline and notification event is there once, with the
    same time (status, FILETIME or raw text) and the body values listed, and
    WLP writes no other event for these files;
  - the unchanged WebCache copy, the damaged one and the cut one are read: the
    damaged copy is partial with a webcache.damaged error naming page 379, its
    events equal the unchanged copy's one for one, and exactly the events read
    from page 379 carry a note that the page is damaged; the cut copy is
    partial, every event it has equals the unchanged copy's, and every event it
    lost was on a page past its end or in a table that has a damage error;
  - the non-ESE file and the lone log are unsupported, with the reason given.
"""
import base64
import datetime
import json
import os
import shutil
import sqlite3
import sys

FILETIME_UNIX = 116444736000000000
EPOCH_1601 = datetime.datetime(1601, 1, 1)
DAMAGED_PAGE = 379
CUT_PAGES = 200


def ft_of_seconds(s):
    return s * 10**7 + FILETIME_UNIX


def ft_of_text(t):
    d = datetime.datetime.fromisoformat(t.replace(" ", "T"))
    return (d - EPOCH_1601) // datetime.timedelta(microseconds=1) * 10


def schema_of(path):
    con = sqlite3.connect("file:%s?immutable=1" % os.path.abspath(path), uri=True)
    sql = [r[0] for r in con.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND sql IS NOT NULL ORDER BY rowid")]
    con.close()
    return sql


def new_db(path, schema):
    if os.path.exists(path):
        os.remove(path)
    con = sqlite3.connect(path)
    con.execute("PRAGMA journal_mode = DELETE")
    for s in schema:
        con.execute(s)
    return con


def guid(n):
    return bytes([n]) * 16


class Truth:
    def __init__(self):
        self.events = []

    def add(self, rel, table, rowid, kind, time, values=None, note=None):
        self.events.append({"relative_path": rel, "table": table, "rowid": rowid, "kind": kind,
                            "time": time, "values": values or {}, "note": note})


def timeline(inp, truth, sample):
    rel = "timeline/ActivitiesCache.db"
    path = os.path.join(inp, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    con = new_db(path, schema_of(sample))
    app = json.dumps([{"application": "C:\\Tools\\editor.exe", "platform": "x_exe_path"},
                      {"application": "Contoso.Editor", "platform": "packageId"}])
    engaged = json.dumps({"type": "UserEngaged", "reportingApp": "ShellActivityMonitor",
                          "activeDurationSeconds": 60, "userTimezone": "Europe/London"})
    clip = json.dumps([{"content": base64.b64encode("copied text".encode()).decode(), "formatName": "Text"}])
    times = {"StartTime": 1700000000, "EndTime": 1700000060, "LastModifiedTime": 1700000061,
             "LastModifiedOnClient": 1700000062, "OriginalLastModifiedOnClient": 1700000063,
             "CreatedInCloud": 1700000064, "ExpirationTime": 1702592000, "LocalExpirationTime": 1702592001}
    kinds = {"StartTime": "started", "EndTime": "ended", "LastModifiedTime": "last_modified",
             "LastModifiedOnClient": "last_modified_on_client",
             "OriginalLastModifiedOnClient": "original_last_modified_on_client",
             "CreatedInCloud": "created_in_cloud", "ExpirationTime": "expires",
             "LocalExpirationTime": "local_expiration"}

    def activity(rowid, ident, payload, t, clipboard=None, atype=6):
        cols = dict(Id=guid(ident), AppId=app, ActivityType=atype, ActivityStatus=1, Payload=payload,
                    ClipboardPayload=clipboard, ETag=ident, **t)
        con.execute("INSERT INTO Activity (rowid, %s) VALUES (?, %s)" % (
            ", ".join("[%s]" % k for k in cols), ", ".join("?" for _ in cols)), [rowid] + list(cols.values()))
        con.execute("INSERT INTO Activity_PackageId VALUES (?, 'packageid', 'Contoso.Editor', ?)",
                    (guid(ident), 1702592000))

    # every time column set, a UserEngaged JSON payload, clipboard text
    activity(1, 1, engaged.encode(), times, clip.encode(), atype=16)
    v = {"application": "C:\\Tools\\editor.exe", "activity_type_name": "CopyPaste",
         "payload_json": json.loads(engaged), "clipboard_text": ["copied text"]}
    for c, s in times.items():
        truth.add(rel, "Activity", 1, "activity_" + kinds[c], {"status": "valid", "filetime": ft_of_seconds(s)}, v)
    # a payload that is not JSON: kept, flagged, and the row still read
    t2 = {"StartTime": 1700000100, "LastModifiedTime": 1700000101, "EndTime": 0}
    activity(2, 2, b"not json {", t2)
    for c in ("StartTime", "LastModifiedTime"):
        truth.add(rel, "Activity", 2, "activity_" + kinds[c],
                  {"status": "valid", "filetime": ft_of_seconds(t2[c])},
                  {"Payload": "not json {", "Payload_not_json": True})
    # a payload that is not UTF-8: kept as hex
    bad = b"\xff\xfe{\x00"
    activity(3, 3, bad, {"StartTime": 1700000200, "LastModifiedTime": 0})
    truth.add(rel, "Activity", 3, "activity_started", {"status": "valid", "filetime": ft_of_seconds(1700000200)},
              {"Payload": bad.hex(), "Payload_not_utf8": True})
    # a time past what a FILETIME can hold: an invalid event with the raw value
    activity(4, 4, None, {"StartTime": 10**15, "LastModifiedTime": 0})
    truth.add(rel, "Activity", 4, "activity_started", {"status": "invalid", "raw": str(10**15)})
    # an operation queued for upload, every time column set
    op = {c: s for c, s in times.items() if c != "LocalExpirationTime"}  # not in this table
    op.update({"CreatedTime": 1700000300, "OperationExpirationTime": 1702592300, "ThrottleReleaseTime": 1700000400})
    cols = dict(OperationOrder=1, Id=guid(5), OperationType=1, AppId=app, ActivityType=5,
                Payload=json.dumps({"displayText": "notes.txt", "appDisplayName": "Editor"}).encode(),
                PatchFields=b'["Payload"]', UploadAllowedByPolicy=1, ETag=5, **op)
    con.execute("INSERT INTO ActivityOperation (%s) VALUES (%s)" % (
        ", ".join("[%s]" % k for k in cols), ", ".join("?" for _ in cols)), list(cols.values()))
    opk = {"CreatedTime": "operation_created", "OperationExpirationTime": "operation_expires",
           "ThrottleReleaseTime": "operation_throttle_release"}
    for c, s in op.items():
        truth.add(rel, "ActivityOperation", 1, opk.get(c) or "operation_activity_" + kinds[c],
                  {"status": "valid", "filetime": ft_of_seconds(s)},
                  {"activity_type_name": "ExecuteOpen", "PatchFields": '["Payload"]'})
    con.commit()
    con.close()


def notifications(inp, truth, sample):
    rel = "notifications/wpndatabase.db"
    path = os.path.join(inp, *rel.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    con = new_db(path, schema_of(sample))
    h = "INSERT INTO NotificationHandler (RecordId, PrimaryId, HandlerType, CreatedTime, ModifiedTime) VALUES (?, ?, ?, ?, ?)"
    con.execute(h, (1, "Contoso.Mail_abc!App", "app:immersive", "2024-03-01 10:00:00", "2024-03-02 11:30:15.250"))
    truth.add(rel, "NotificationHandler", 1, "handler_created",
              {"status": "valid", "filetime": ft_of_text("2024-03-01 10:00:00"), "raw": "2024-03-01 10:00:00"})
    truth.add(rel, "NotificationHandler", 1, "handler_modified",
              {"status": "valid", "filetime": ft_of_text("2024-03-02 11:30:15.250"), "raw": "2024-03-02 11:30:15.250"})
    # a created time that is not a date; the NULL modified time gives no event
    con.execute(h, (2, "Contoso.Bad", "app:desktop", "yesterday", None))
    truth.add(rel, "NotificationHandler", 2, "handler_created", {"status": "invalid", "raw": "yesterday"})
    # no time at all: one event with a missing time
    con.execute(h, (3, "Contoso.Empty", "app:desktop", None, None))
    truth.add(rel, "NotificationHandler", 3, "handler_created", {"status": "missing"},
              note="the record has no time set")
    n = ("INSERT INTO Notification ([Order], Id, HandlerId, Type, Payload, Tag, [Group], ExpiryTime, ArrivalTime, PayloadType)"
         " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
    toast = ('<toast><visual><binding template="ToastGeneric"><text>New message</text>'
             '<text>Meeting moved to 3 pm</text></binding></visual></toast>')
    arr, exp = ft_of_text("2024-03-02 12:00:00.123456") + 7, ft_of_text("2024-03-05 12:00:00")
    con.execute(n, (1, 101, 1, "toast", toast.encode(), "t1", "g1", exp, arr, "Xml"))
    con.execute("INSERT INTO NotificationData VALUES (101, 'subject', 'Meeting')")
    con.execute("INSERT INTO NotificationData VALUES (101, 'sender', 'Contoso')")
    v = {"payload_texts": ["New message", "Meeting moved to 3 pm"], "HandlerPrimaryId": "Contoso.Mail_abc!App",
         "HandlerType": "app:immersive",
         "NotificationData": [{"Key": "subject", "Value": "Meeting"}, {"Key": "sender", "Value": "Contoso"}]}
    truth.add(rel, "Notification", 1, "notification_arrived", {"status": "valid", "filetime": arr}, v)
    truth.add(rel, "Notification", 1, "notification_expires", {"status": "valid", "filetime": exp}, v)
    # a payload that is not UTF-8, no expiry (0)
    bad = b"<toast>\xff</toast>"
    arr2 = ft_of_text("2024-03-03 08:00:00")
    con.execute(n, (2, 102, 1, "toast", bad, None, None, 0, arr2, "Xml"))
    truth.add(rel, "Notification", 2, "notification_arrived", {"status": "valid", "filetime": arr2},
              {"Payload": bad.hex(), "Payload_not_utf8": True, "NotificationData": []})
    # XML that does not parse: the payload is kept and no texts are given
    arr3 = ft_of_text("2024-03-03 09:00:00")
    con.execute(n, (3, 103, 2, "tile", b"<tile><text>unclosed", None, None, 0, arr3, "Xml"))
    truth.add(rel, "Notification", 3, "notification_arrived", {"status": "valid", "filetime": arr3},
              {"Payload": "<tile><text>unclosed", "payload_texts": None, "HandlerPrimaryId": "Contoso.Bad"})
    con.commit()
    con.close()


def webcache(inp, sample):
    d = open(sample, "rb").read()
    ps = int.from_bytes(d[236:240], "little")
    for sub, data in (("clean", d), ("damaged", None), ("cut", d[:CUT_PAGES * ps]),
                      ("not_ese", b"this is not an ESE database\r\n" * 64)):
        os.makedirs(os.path.join(inp, "webcache", sub), exist_ok=True)
        if data is None:
            b = bytearray(d)
            off = (DAMAGED_PAGE + 1) * ps + ps // 2
            b[off:off + 64] = b"\xaa" * 64
            data = bytes(b)
        open(os.path.join(inp, "webcache", sub, "WebCacheV01.dat"), "wb").write(data)
    os.makedirs(os.path.join(inp, "webcache", "lone_log"), exist_ok=True)
    open(os.path.join(inp, "webcache", "lone_log", "V01.log"), "wb").write(b"\0" * 4096)
    return ps


def make(out_dir, timeline_sample, wpn_sample, webcache_sample):
    inp = os.path.join(out_dir, "input")
    if os.path.exists(inp):
        shutil.rmtree(inp)
    os.makedirs(inp)
    truth = Truth()
    timeline(inp, truth, timeline_sample)
    notifications(inp, truth, wpn_sample)
    ps = webcache(inp, webcache_sample)
    with open(os.path.join(out_dir, "truth.json"), "w", encoding="utf-8") as fh:
        json.dump({"events": truth.events, "webcache_page_size": ps}, fh, indent=1)
    print("wrote %d expected events and 5 WebCache cases under %s" % (len(truth.events), inp))


def check(out_dir, wlp_out):
    truth = json.load(open(os.path.join(out_dir, "truth.json"), encoding="utf-8"))
    m = json.load(open(os.path.join(wlp_out, "manifest.json"), encoding="utf-8"))
    files = {f["relative_path"]: f for f in m["files"]}
    problems = []
    got = {}
    wc = {}
    for line in open(os.path.join(wlp_out, "timeline.jsonl"), encoding="utf-8"):
        o = json.loads(line)
        a, rel = o["source"]["artifact"], o["source"]["relative_path"]
        if a in ("windows_timeline", "windows_push_notifications"):
            b = o[a]
            k = (rel, o["locator"]["table"], o["locator"]["rowid"], b["kind"])
            if k in got:
                problems.append("event %s written twice" % (k,))
            got[k] = o
        elif a == "webcache":
            sub = rel.split("/")[1]
            b = o["webcache"]
            k = (o["locator"]["table"], o["locator"]["row"], b.get("event"))
            wc.setdefault(sub, {})[k] = o
    want = set()
    for e in truth["events"]:
        k = (e["relative_path"], e["table"], e["rowid"], e["kind"])
        want.add(k)
        o = got.get(k)
        if o is None:
            problems.append("missing event %s" % (k,))
            continue
        a = o["source"]["artifact"]
        t, wt = o["time"], e["time"]
        if t["status"] != wt["status"]:
            problems.append("%s: time status %s, expected %s" % (k, t["status"], wt["status"]))
        if "filetime" in wt and t.get("filetime") != wt["filetime"]:
            problems.append("%s: FILETIME %s, expected %s" % (k, t.get("filetime"), wt["filetime"]))
        if "raw" in wt and t.get("raw") != wt["raw"]:
            problems.append("%s: raw %r, expected %r" % (k, t.get("raw"), wt["raw"]))
        if o["locator"]["view"] != "file":
            problems.append("%s: view %s" % (k, o["locator"]["view"]))
        for vk, vv in e["values"].items():
            if o[a].get(vk) != vv:
                problems.append("%s: %s is %r, expected %r" % (k, vk, o[a].get(vk), vv))
        if e["note"] and e["note"] not in (o.get("notes") or []):
            problems.append("%s: no note %r" % (k, e["note"]))
    for k in got:
        if k not in want:
            problems.append("unexpected event %s" % (k,))
    for rel in ("timeline/ActivitiesCache.db", "notifications/wpndatabase.db"):
        f = files.get(rel)
        if f is None or f["disposition"] != "parsed_with_events" or f["errors"] or f["warnings"]:
            problems.append("%s: %s" % (rel, f and (f["disposition"], f["errors"], f["warnings"])))

    # WebCache: the damaged and cut copies against the unchanged one
    errs = {}
    for line in open(os.path.join(wlp_out, "errors.jsonl"), encoding="utf-8"):
        o = json.loads(line)
        if o.get("source"):
            errs.setdefault(o["source"]["relative_path"], []).append(o)
    clean = wc.get("clean", {})
    if not clean:
        problems.append("no events from the unchanged WebCache copy")
    rel = "webcache/damaged/WebCacheV01.dat"
    dm = wc.get("damaged", {})
    f = files.get(rel, {})
    if f.get("disposition") != "partial":
        problems.append("%s: disposition %s, expected partial" % (rel, f.get("disposition")))
    if not any(e["code"] == "webcache.damaged" and "page %d:" % DAMAGED_PAGE in e["message"] for e in errs.get(rel, [])):
        problems.append("%s: no webcache.damaged error naming page %d" % (rel, DAMAGED_PAGE))
    if set(dm) != set(clean):
        problems.append("%s: %d events, the unchanged copy %d" % (rel, len(dm), len(clean)))
    noted = 0
    for k, o in dm.items():
        c = clean.get(k)
        if c is None:
            continue
        on_page = o["locator"]["page"] == DAMAGED_PAGE
        has_note = any("is damaged" in n for n in o.get("notes") or [])
        if on_page != has_note:
            problems.append("%s %s: page %s, damage note %s" % (rel, k, o["locator"]["page"], has_note))
        noted += has_note
        if not on_page and (o["webcache"] != c["webcache"] or o["time"] != c["time"]):
            problems.append("%s %s: differs from the unchanged copy off the damaged page" % (rel, k))
    if not noted:
        problems.append("%s: no event read from page %d" % (rel, DAMAGED_PAGE))
    rel = "webcache/cut/WebCacheV01.dat"
    cut = wc.get("cut", {})
    f = files.get(rel, {})
    if f.get("disposition") != "partial":
        problems.append("%s: disposition %s, expected partial" % (rel, f.get("disposition")))
    damaged_tables = {e["message"].split(":")[0][len("table "):] for e in errs.get(rel, [])
                      if e["code"] == "webcache.damaged" and e["message"].startswith("table ")}
    db_pages = CUT_PAGES - 2
    lost = 0
    for k, c in clean.items():
        o = cut.get(k)
        if o is None:
            lost += 1
            if c["locator"]["page"] <= db_pages and k[0] not in damaged_tables:
                problems.append("%s %s: lost though its page %d is inside the cut file and its table reported no damage"
                                % (rel, k, c["locator"]["page"]))
        elif o["webcache"] != c["webcache"] or o["time"] != c["time"]:
            problems.append("%s %s: differs from the unchanged copy" % (rel, k))
    for k in cut:
        if k not in clean:
            problems.append("%s %s: not in the unchanged copy" % (rel, k))
    if not lost:
        problems.append("%s: nothing lost by cutting the file" % rel)
    for rel, why in (("webcache/not_ese/WebCacheV01.dat", "not an ESE database"),
                     ("webcache/lone_log/V01.log", "no WebCacheV01.dat beside it")):
        f = files.get(rel, {})
        if f.get("disposition") != "unsupported" or why not in (f.get("reason") or ""):
            problems.append("%s: %s %r" % (rel, f.get("disposition"), f.get("reason")))
    summary = {
        "ok": not problems,
        "sqlite_events_expected": len(want),
        "sqlite_events_written": len(got),
        "webcache_events_unchanged_copy": len(clean),
        "webcache_events_damaged_copy": len(dm),
        "webcache_events_noted_damaged": noted,
        "webcache_events_cut_copy": len(cut),
        "webcache_events_lost_by_cut": lost,
        "problems": problems[:50],
        "problem_count": len(problems),
    }
    print(json.dumps(summary, indent=1))
    return 0 if not problems else 1


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "make":
        make(*sys.argv[2:])
    elif len(sys.argv) == 4 and sys.argv[1] == "check":
        sys.exit(check(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)
