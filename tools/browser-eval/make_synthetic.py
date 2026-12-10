"""Write synthetic Chromium and Firefox browser databases with the current
schemas, a committed WAL and a hot rollback journal, plus the events WLP must
write for them (test tooling; the databases are made here with Python's own
sqlite3 module, not by WLP).

usage:
  python -I tools/browser-eval/make_synthetic.py make <out dir> <history.70.sql> <version_163.sql>
  python -I tools/browser-eval/make_synthetic.py check <out dir> <wlp out dir>

The two .sql files are Chromium's own schema dumps for the current History
(version 70) and Web Data (version 163) databases, fetched by hash with
tests/fixtures/browser-samples.lock (chromium/chromium
b57da4e8340358ba364a0c8623a6e81b977dceb2,
components/test/data/{history/history.70.sql,web_database/version_163.sql}).
The Cookies (version 24) table is the CREATE TABLE in
net/extras/sqlite/sqlite_persistent_cookie_store.cc at that commit; the
Firefox tables are the CREATE statements of toolkit/components/places/
nsPlacesTables.h (places schema 89) and CookiePersistentStorage.cpp
CreateTableWorker (cookies schema 17) at mozilla-central
f0f8ee76aec083407118a7b6daf6ebe4bc926544. docs/browser.md has the details.

`make` writes the tree under <out dir>/input and the expected events to
<out dir>/truth.json. `check` compares WLP's timeline with truth.json: every
expected event must be there once with the same view, time and values, and
WLP must write no other browser event for these files.
"""
import datetime
import json
import os
import shutil
import sqlite3
import sys

EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
WEBKIT_DIFF_US = 11644473600 * 1000000


def us(iso):
    """Microseconds since 1970 of an ISO 8601 UTC time."""
    d = datetime.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return (d - EPOCH) // datetime.timedelta(microseconds=1)


def webkit(iso):
    return us(iso) + WEBKIT_DIFF_US


def wlp_time(t_us):
    """WLP's rendering of a time: seven fractional digits and Z."""
    d = EPOCH + datetime.timedelta(microseconds=t_us)
    return d.strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond:06d}0Z"


class Truth:
    def __init__(self):
        self.events = []

    def add(self, rel, artifact, kind, view, t_us, ident, values=None, changed=False):
        self.events.append({
            "relative_path": rel, "artifact": artifact, "kind": kind, "view": view,
            "time": wlp_time(t_us), "ident": ident, "values": values or {}, "changed": changed,
        })


CHROMIUM_COOKIES_24 = (
    # net/extras/sqlite/sqlite_persistent_cookie_store.cc, CreateV24Schema
    "CREATE TABLE cookies(creation_utc INTEGER NOT NULL,host_key TEXT NOT NULL,"
    "top_frame_site_key TEXT NOT NULL,name TEXT NOT NULL,value TEXT NOT NULL,"
    "encrypted_value BLOB NOT NULL,path TEXT NOT NULL,expires_utc INTEGER NOT NULL,"
    "is_secure INTEGER NOT NULL,is_httponly INTEGER NOT NULL,last_access_utc INTEGER NOT NULL,"
    "has_expires INTEGER NOT NULL,is_persistent INTEGER NOT NULL,priority INTEGER NOT NULL,"
    "samesite INTEGER NOT NULL,source_scheme INTEGER NOT NULL,source_port INTEGER NOT NULL,"
    "last_update_utc INTEGER NOT NULL,source_type INTEGER NOT NULL,"
    "has_cross_site_ancestor INTEGER NOT NULL);"
    "CREATE UNIQUE INDEX cookies_unique_index ON cookies(host_key, top_frame_site_key, "
    "has_cross_site_ancestor, name, path, source_scheme, source_port);"
    "CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);"
    "INSERT INTO meta VALUES('version','24');INSERT INTO meta VALUES('last_compatible_version','24');"
)

FIREFOX_PLACES = (
    # toolkit/components/places/nsPlacesTables.h (the tables WLP reads)
    "CREATE TABLE moz_origins ( id INTEGER PRIMARY KEY, prefix TEXT NOT NULL, host TEXT NOT NULL, "
    "frecency INTEGER NOT NULL, recalc_frecency INTEGER NOT NULL DEFAULT 0, alt_frecency INTEGER, "
    "recalc_alt_frecency INTEGER NOT NULL DEFAULT 0, UNIQUE (prefix, host) );"
    "CREATE TABLE moz_places (   id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, "
    "rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, "
    "typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER , "
    "guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL , "
    "description TEXT, preview_image_url TEXT, site_name TEXT, "
    "origin_id INTEGER REFERENCES moz_origins(id), recalc_frecency INTEGER NOT NULL DEFAULT 0, "
    "alt_frecency INTEGER, recalc_alt_frecency INTEGER NOT NULL DEFAULT 0);"
    "CREATE TABLE moz_historyvisits (  id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, "
    "visit_date INTEGER, visit_type INTEGER, session INTEGER, source INTEGER DEFAULT 0 NOT NULL, "
    "triggeringPlaceId INTEGER, userContextId INTEGER NOT NULL DEFAULT 0);"
    "CREATE TABLE moz_annos (  id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL, anno_attribute_id INTEGER, "
    "content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, "
    "dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0);"
    "CREATE TABLE moz_anno_attributes (  id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);"
    "CREATE TABLE moz_items_annos (  id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL, "
    "anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0, expiration INTEGER DEFAULT 0, "
    "type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0, lastModified INTEGER DEFAULT 0);"
    "CREATE TABLE moz_bookmarks (  id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER DEFAULT NULL, "
    "parent INTEGER, position INTEGER, title LONGVARCHAR, keyword_id INTEGER, folder_type TEXT, "
    "dateAdded INTEGER, lastModified INTEGER, guid TEXT, syncStatus INTEGER NOT NULL DEFAULT 0, "
    "syncChangeCounter INTEGER NOT NULL DEFAULT 1);"
    "CREATE TABLE moz_bookmarks_deleted (  guid TEXT PRIMARY KEY, dateRemoved INTEGER NOT NULL DEFAULT 0);"
    "PRAGMA user_version = 89;"
)

FIREFOX_COOKIES_17 = (
    # netwerk/cookie/CookiePersistentStorage.cpp CreateTableWorker, schema 17
    "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', "
    "name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, "
    "creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, "
    "sameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0, isPartitionedAttributeSet INTEGER DEFAULT 0, "
    "updateTime INTEGER, CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes));"
    "PRAGMA user_version = 17;"
)

FIREFOX_COOKIES_15 = (
    # the same table before schema 16 (no updateTime; expiry in seconds)
    "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', "
    "name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, "
    "creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, "
    "sameSite INTEGER DEFAULT 0, rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0, "
    "CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes));"
    "PRAGMA user_version = 15;"
)

PROFILE = "DFIR_SYNTH-PC_20261210/06_Browser"


def snapshot(con, path, out_path, sidecars):
    """Copy a database and its sidecars while `con` still holds them open
    (closing the last connection would checkpoint the WAL or roll back)."""
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    shutil.copyfile(path, out_path)
    for s in sidecars:
        shutil.copyfile(path + s, out_path + s)


def chrome_history(work, inp, truth, schema_sql):
    rel = f"{PROFILE}/alice/Chrome/Default/History"
    p = os.path.join(work, "History")
    con = sqlite3.connect(p, isolation_level=None)
    con.executescript(schema_sql)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    A = "chromium_history"
    urls = [
        (1, "https://www.example.com/", "Example Domain", 3, 1, 0, "2026-11-01T09:00:03.500000Z"),
        (2, "https://www.google.com/search?q=wlp+timeline", "wlp timeline - Google Search", 1, 0, 0, "2026-11-01T09:00:10Z"),
        (3, "https://downloads.example.net/tool.zip", "", 1, 0, 1, "2026-11-01T09:01:00Z"),
    ]
    for u in urls:
        con.execute("INSERT INTO urls(id,url,title,visit_count,typed_count,last_visit_time,hidden) VALUES(?,?,?,?,?,?,?)",
                    (*u[:5], webkit(u[6]), u[5]))
    # transition: core | qualifiers (ui/base/page_transition_types.h)
    visits = [
        # id, url, time, from_visit, transition, source
        (1, 1, "2026-11-01T09:00:00.123456Z", 0, 0x00000001 | 0x02000000 | 0x10000000 | 0x20000000, None),  # TYPED|FROM_ADDRESS_BAR|CHAIN_START|CHAIN_END
        (2, 2, "2026-11-01T09:00:10Z", 1, 0x00000005 | 0x30000000, 0),  # GENERATED, synced
        (3, 1, "2026-11-01T09:00:03.500000Z", 2, 0x00000000 | 0x30000000, None),  # LINK
        (4, 3, "2026-11-01T09:01:00Z", 3, 0x00000000 | 0x30000000, None),
    ]
    for v in visits:
        con.execute("INSERT INTO visits(id,url,visit_time,from_visit,transition,segment_id,visit_duration,"
                    "incremented_omnibox_typed_score,opener_visit,originator_cache_guid,originator_visit_id,"
                    "originator_from_visit,originator_opener_visit,is_known_to_sync,consider_for_ntp_most_visited,"
                    "visited_link_id,app_id) VALUES(?,?,?,?,?,0,0,0,0,'',0,0,0,0,0,0,NULL)",
                    (v[0], v[1], webkit(v[2]), v[3], v[4]))
        if v[5] is not None:
            con.execute("INSERT INTO visit_source VALUES(?,?)", (v[0], v[5]))
    con.execute("INSERT INTO keyword_search_terms VALUES(2,2,'wlp timeline','wlp timeline')")
    con.execute(
        "INSERT INTO downloads(id,guid,current_path,target_path,start_time,received_bytes,total_bytes,state,"
        "danger_type,interrupt_reason,hash,end_time,opened,last_access_time,transient,referrer,site_url,"
        "embedder_download_data,tab_url,tab_referrer_url,http_method,by_ext_id,by_ext_name,"
        "by_web_app_id,etag,last_modified,mime_type,original_mime_type) "
        "VALUES(1,'6F1F6C1B-2E0A-4E55-9E39-4E1C2D9A1B10','C:\\Users\\alice\\Downloads\\tool.zip',"
        "'C:\\Users\\alice\\Downloads\\tool.zip',?,4096,4096,1,0,0,X'0011aabb',?,1,0,0,"
        "'https://www.example.com/','','','https://www.example.com/','','GET','','','','','',"
        "'application/zip','application/zip')",
        (webkit("2026-11-01T09:01:00.250000Z"), webkit("2026-11-01T09:01:02.750000Z")))
    con.execute("INSERT INTO downloads_url_chains VALUES(1,0,'https://www.example.com/get?tool')")
    con.execute("INSERT INTO downloads_url_chains VALUES(1,1,'https://downloads.example.net/tool.zip')")
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    # committed to the WAL and never checkpointed: a new visit, a changed
    # page title (every visit of that URL changes), a deleted download
    con.execute("BEGIN")
    con.execute("INSERT INTO urls(id,url,title,visit_count,typed_count,last_visit_time,hidden) "
                "VALUES(4,'https://exfil.example.org/upload','Upload',1,0,?,0)", (webkit("2026-11-01T09:05:00Z"),))
    con.execute("INSERT INTO visits(id,url,visit_time,from_visit,transition,segment_id,visit_duration,"
                "incremented_omnibox_typed_score,opener_visit,originator_cache_guid,originator_visit_id,"
                "originator_from_visit,originator_opener_visit,is_known_to_sync,consider_for_ntp_most_visited,"
                "visited_link_id,app_id) VALUES(5,4,?,4,?,0,0,0,0,'',0,0,0,0,0,0,NULL)",
                (webkit("2026-11-01T09:05:00Z"), 0x00000007 | 0x30000000))  # FORM_SUBMIT
    con.execute("COMMIT")
    con.execute("BEGIN")
    con.execute("UPDATE urls SET title='Example Domain (edited)' WHERE id=1")
    con.execute("DELETE FROM downloads WHERE id=1")
    con.execute("DELETE FROM downloads_url_chains WHERE id=1")
    con.execute("COMMIT")
    out = os.path.join(inp, rel)
    snapshot(con, p, out, ["-wal"])
    con.close()

    vtimes = {v[0]: v[2] for v in visits}
    # URL 1's title changed in the WAL. Visits 1 and 3 are of URL 1, and
    # visits 2 and 4 came from visits 1 and 3 (their from_title is URL 1's
    # title), so all four are written as the file held them and as the
    # browser reads them now.
    old, new = "Example Domain", "Example Domain (edited)"
    for vid in (1, 3):
        truth.add(rel, A, "page_visited", "file_superseded_by_wal", us(vtimes[vid]), {"visit_id": vid},
                  {"title": old}, changed=True)
        truth.add(rel, A, "page_visited", "wal", us(vtimes[vid]), {"visit_id": vid},
                  {"title": new}, changed=True)
    truth.events[-4]["values"].update({"transition_core_name": "TYPED",
                                       "transition_qualifiers": ["FROM_ADDRESS_BAR", "CHAIN_START", "CHAIN_END"]})
    v2 = {"url": urls[1][1], "transition_core_name": "GENERATED", "visit_source": 0,
          "visit_source_name": "SYNCED", "search_terms": ["wlp timeline"], "from_url": urls[0][1]}
    truth.add(rel, A, "page_visited", "file_superseded_by_wal", us(vtimes[2]), {"visit_id": 2},
              dict(v2, from_title=old), changed=True)
    truth.add(rel, A, "page_visited", "wal", us(vtimes[2]), {"visit_id": 2}, dict(v2, from_title=new), changed=True)
    v4 = {"url": urls[2][1], "hidden": 1, "transition_core_name": "LINK", "from_url": urls[0][1]}
    truth.add(rel, A, "page_visited", "file_superseded_by_wal", us(vtimes[4]), {"visit_id": 4},
              dict(v4, from_title=old), changed=True)
    truth.add(rel, A, "page_visited", "wal", us(vtimes[4]), {"visit_id": 4}, dict(v4, from_title=new), changed=True)
    truth.add(rel, A, "page_visited", "wal", us("2026-11-01T09:05:00Z"), {"visit_id": 5},
              {"url": "https://exfil.example.org/upload", "transition_core_name": "FORM_SUBMIT",
               "from_url": urls[2][1]})
    # the download the WAL deleted: still in the file
    for kind, t in (("download_started", "2026-11-01T09:01:00.250000Z"), ("download_finished", "2026-11-01T09:01:02.750000Z")):
        truth.add(rel, A, kind, "file_superseded_by_wal", us(t), {"id": 1},
                  {"target_path": "C:\\Users\\alice\\Downloads\\tool.zip", "state_name": "COMPLETE",
                   "url_chain": ["https://www.example.com/get?tool", "https://downloads.example.net/tool.zip"],
                   "hash": "0011aabb", "opened": 1, "mime_type": "application/zip"})


def chrome_history_journal(work, inp, truth, schema_sql):
    """A rollback-journal History with a transaction that never committed:
    its changes are already in the database file (the page cache spilled)
    and the hot journal holds the pages as they were."""
    rel = f"{PROFILE}/bob/Edge/Profile 1/History"
    p = os.path.join(work, "History-journal")
    con = sqlite3.connect(p, isolation_level=None)
    con.executescript(schema_sql)
    con.execute("PRAGMA journal_mode=DELETE")
    A = "chromium_history"
    con.execute("INSERT INTO urls(id,url,title,visit_count,typed_count,last_visit_time,hidden) "
                "VALUES(1,'https://intranet.example.com/','Intranet',1,0,?,0)", (webkit("2026-11-02T08:00:00Z"),))
    con.execute("INSERT INTO visits(id,url,visit_time,from_visit,transition,segment_id,visit_duration,"
                "incremented_omnibox_typed_score,opener_visit,originator_cache_guid,originator_visit_id,"
                "originator_from_visit,originator_opener_visit,is_known_to_sync,consider_for_ntp_most_visited,"
                "visited_link_id,app_id) VALUES(1,1,?,0,?,0,0,0,0,'',0,0,0,0,0,0,NULL)",
                (webkit("2026-11-02T08:00:00Z"), 0x00000001 | 0x30000000))
    # filler in a table WLP does not read, so the uncommitted change below
    # lands on a page of its own and the cache can spill
    con.executemany("INSERT INTO segment_usage(id,segment_id,time_slot,visit_count) VALUES(?,?,?,?)",
                    [(i, i, i, 1) for i in range(1, 2001)])
    con.execute("PRAGMA cache_size=1")
    con.execute("BEGIN")
    con.execute("INSERT INTO urls(id,url,title,visit_count,typed_count,last_visit_time,hidden) "
                "VALUES(2,'https://never-committed.example.com/','Uncommitted',1,0,?,0)", (webkit("2026-11-02T08:10:00Z"),))
    con.execute("INSERT INTO visits(id,url,visit_time,from_visit,transition,segment_id,visit_duration,"
                "incremented_omnibox_typed_score,opener_visit,originator_cache_guid,originator_visit_id,"
                "originator_from_visit,originator_opener_visit,is_known_to_sync,consider_for_ntp_most_visited,"
                "visited_link_id,app_id) VALUES(2,2,?,1,?,0,0,0,0,'',0,0,0,0,0,0,NULL)",
                (webkit("2026-11-02T08:10:00Z"), 0x00000000 | 0x30000000))
    con.execute("UPDATE segment_usage SET visit_count = visit_count + 1")
    out = os.path.join(inp, rel)
    snapshot(con, p, out, ["-journal"])
    con.execute("ROLLBACK")
    con.close()
    # the generator checks its own premise: the uncommitted visit must be in
    # the copied file, and gone once the journal is rolled back
    chk = sqlite3.connect(f"file:{out}?immutable=1", uri=True)
    n = chk.execute("SELECT count(*) FROM visits WHERE id=2").fetchone()[0]
    chk.close()
    if n != 1:
        raise SystemExit("make_synthetic: the uncommitted visit did not reach the database file; the journal case is void")
    truth.add(rel, A, "page_visited", "file_and_journal", us("2026-11-02T08:00:00Z"), {"visit_id": 1},
              {"url": "https://intranet.example.com/"})
    truth.add(rel, A, "page_visited", "file_uncommitted", us("2026-11-02T08:10:00Z"), {"visit_id": 2},
              {"url": "https://never-committed.example.com/", "from_url": "https://intranet.example.com/"})


def chrome_cookies(work, inp, truth):
    rel = f"{PROFILE}/alice/Chrome/Default/Network/Cookies"
    out = os.path.join(inp, rel)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    con = sqlite3.connect(out, isolation_level=None)
    con.executescript(CHROMIUM_COOKIES_24)
    A = "chromium_cookies"
    rows = [
        # host, name, value, enc, created, accessed, expires, updated
        (".example.com", "sid", "", b"v10" + b"\x00" * 29, "2026-11-01T09:00:01Z", "2026-11-01T09:04:00Z", "2027-11-01T09:00:01Z", "2026-11-01T09:00:01Z"),
        ("www.example.com", "session", "plain", b"", "2026-11-01T09:00:02Z", "2026-11-01T09:00:02Z", None, "2026-11-01T09:00:02Z"),
    ]
    for i, r in enumerate(rows):
        con.execute("INSERT INTO cookies VALUES(?,?,'',?,?,?,'/',?,1,1,?,?,?,1,0,2,443,?,0,0)",
                    (webkit(r[4]), r[0], r[1], r[2], r[3], webkit(r[6]) if r[6] else 0, webkit(r[5]),
                     1 if r[6] else 0, 1 if r[6] else 0, webkit(r[7])))
    con.close()
    for r in rows:
        ident = {"host_key": r[0], "name": r[1]}
        vals = {"value": r[2], "encrypted_value_bytes": len(r[3])}
        truth.add(rel, A, "cookie_created", "file", us(r[4]), ident, vals)
        truth.add(rel, A, "cookie_last_accessed", "file", us(r[5]), ident, vals)
        truth.add(rel, A, "cookie_last_updated", "file", us(r[7]), ident, vals)
        if r[6]:
            truth.add(rel, A, "cookie_expires", "file", us(r[6]), ident, vals)


def chrome_web_data(work, inp, truth, schema_sql):
    rel = f"{PROFILE}/bob/Edge/Profile 1/Web Data"
    out = os.path.join(inp, rel)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    con = sqlite3.connect(out, isolation_level=None)
    con.executescript(schema_sql)
    A = "chromium_autofill"
    con.execute("INSERT INTO autofill VALUES('username','bob.admin','bob.admin',?,?,4)",
                (us("2026-10-30T12:00:00Z") // 1000000, us("2026-11-02T08:15:00Z") // 1000000))
    con.close()
    ident = {"name": "username", "value": "bob.admin"}
    truth.add(rel, A, "autofill_created", "file", us("2026-10-30T12:00:00Z"), ident, {"count": 4})
    truth.add(rel, A, "autofill_last_used", "file", us("2026-11-02T08:15:00Z"), ident, {"count": 4})


def firefox_places(work, inp, truth):
    rel = f"{PROFILE}/alice/Firefox/x1y2z3.default-release/places.sqlite"
    p = os.path.join(work, "places.sqlite")
    con = sqlite3.connect(p, isolation_level=None)
    con.executescript(FIREFOX_PLACES)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA wal_autocheckpoint=0")
    A = "firefox_places"
    t = us
    con.execute("INSERT INTO moz_places(id,url,title,rev_host,visit_count,hidden,typed,last_visit_date,guid) "
                "VALUES(1,'https://www.mozilla.org/','Mozilla','gro.allizom.www.',1,0,1,?,'p1')", (t("2026-11-03T10:00:00Z"),))
    con.execute("INSERT INTO moz_places(id,url,title,rev_host,visit_count,hidden,typed,last_visit_date,guid) "
                "VALUES(2,'https://files.example.org/report.pdf','report.pdf','gro.elpmaxe.selif.',1,0,0,?,'p2')", (t("2026-11-03T10:02:00Z"),))
    con.execute("INSERT INTO moz_historyvisits(id,from_visit,place_id,visit_date,visit_type,session,source) VALUES(1,0,1,?,2,0,0)",
                (t("2026-11-03T10:00:00.654321Z"),))
    con.execute("INSERT INTO moz_historyvisits(id,from_visit,place_id,visit_date,visit_type,session,source) VALUES(2,1,2,?,7,0,0)",
                (t("2026-11-03T10:02:00Z"),))
    # a download (DownloadHistory.sys.mjs): destinationFileURI at the start,
    # metaData with endTime in milliseconds when it stops
    con.execute("INSERT INTO moz_anno_attributes VALUES(1,'downloads/destinationFileURI')")
    con.execute("INSERT INTO moz_anno_attributes VALUES(2,'downloads/metaData')")
    con.execute("INSERT INTO moz_annos(id,place_id,anno_attribute_id,content,flags,expiration,type,dateAdded,lastModified) "
                "VALUES(1,2,1,'file:///C:/Users/alice/Downloads/report.pdf',0,4,3,?,?)",
                (t("2026-11-03T10:02:00.100000Z"), t("2026-11-03T10:02:00.100000Z")))
    con.execute("INSERT INTO moz_annos(id,place_id,anno_attribute_id,content,flags,expiration,type,dateAdded,lastModified) "
                "VALUES(2,2,2,?,0,4,3,?,?)",
                (json.dumps({"state": 1, "deleted": False, "endTime": t("2026-11-03T10:02:03.500000Z") // 1000, "fileSize": 52344}),
                 t("2026-11-03T10:02:03.600000Z"), t("2026-11-03T10:02:03.600000Z")))
    con.execute("INSERT INTO moz_bookmarks(id,type,fk,parent,position,title,dateAdded,lastModified,guid) "
                "VALUES(1,2,NULL,0,0,'',?,?,'root________')", (t("2026-10-01T00:00:00Z"), t("2026-10-01T00:00:00Z")))
    con.execute("INSERT INTO moz_bookmarks(id,type,fk,parent,position,title,dateAdded,lastModified,guid) "
                "VALUES(2,2,NULL,1,0,'menu',?,?,'menu________')", (t("2026-10-01T00:00:00Z"), t("2026-11-03T10:03:00Z")))
    con.execute("INSERT INTO moz_bookmarks(id,type,fk,parent,position,title,dateAdded,lastModified,guid) "
                "VALUES(3,1,1,2,0,'Mozilla',?,?,'bm3_________')", (t("2026-11-03T10:01:00Z"), t("2026-11-03T10:01:30Z")))
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    # in the WAL: the bookmark is removed and a tombstone written
    con.execute("BEGIN")
    con.execute("DELETE FROM moz_bookmarks WHERE id=3")
    con.execute("INSERT INTO moz_bookmarks_deleted VALUES('bm3_________', ?)", (t("2026-11-03T10:04:00Z"),))
    con.execute("COMMIT")
    out = os.path.join(inp, rel)
    snapshot(con, p, out, ["-wal"])
    con.close()

    truth.add(rel, A, "page_visited", "file_and_wal", t("2026-11-03T10:00:00.654321Z"), {"visit_id": 1},
              {"url": "https://www.mozilla.org/", "host": "www.mozilla.org", "visit_type_name": "TYPED"})
    truth.add(rel, A, "page_visited", "file_and_wal", t("2026-11-03T10:02:00Z"), {"visit_id": 2},
              {"url": "https://files.example.org/report.pdf", "visit_type_name": "DOWNLOAD",
               "from_url": "https://www.mozilla.org/"})
    truth.add(rel, A, "download_started", "file_and_wal", t("2026-11-03T10:02:00.100000Z"), {"id": 1},
              {"destination_uri": "file:///C:/Users/alice/Downloads/report.pdf", "url": "https://files.example.org/report.pdf"})
    truth.add(rel, A, "download_finished", "file_and_wal", t("2026-11-03T10:02:03.500000Z"), {"id": 1},
              {"destination_uri": "file:///C:/Users/alice/Downloads/report.pdf"})
    for bid, title, added, mod in ((1, "", "2026-10-01T00:00:00Z", "2026-10-01T00:00:00Z"),
                                   (2, "menu", "2026-10-01T00:00:00Z", "2026-11-03T10:03:00Z")):
        truth.add(rel, A, "bookmark_added", "file_and_wal", t(added), {"id": bid}, {"title": title})
        truth.add(rel, A, "bookmark_modified", "file_and_wal", t(mod), {"id": bid}, {"title": title})
    truth.add(rel, A, "bookmark_added", "file_superseded_by_wal", t("2026-11-03T10:01:00Z"), {"id": 3},
              {"title": "Mozilla", "url": "https://www.mozilla.org/", "parent_title": "menu"})
    truth.add(rel, A, "bookmark_modified", "file_superseded_by_wal", t("2026-11-03T10:01:30Z"), {"id": 3},
              {"title": "Mozilla"})
    truth.add(rel, A, "bookmark_removed", "wal", t("2026-11-03T10:04:00Z"), {"guid": "bm3_________"}, {})


def firefox_cookies(work, inp, truth):
    A = "firefox_cookies"
    for ver, ddl, rel in (
        (17, FIREFOX_COOKIES_17, f"{PROFILE}/alice/Firefox/x1y2z3.default-release/cookies.sqlite"),
        (15, FIREFOX_COOKIES_15, f"{PROFILE}/carol/Firefox/a9b8c7.default/cookies.sqlite"),
    ):
        out = os.path.join(inp, rel)
        os.makedirs(os.path.dirname(out), exist_ok=True)
        con = sqlite3.connect(out, isolation_level=None)
        con.executescript(ddl)
        exp_iso = "2027-05-01T12:00:00Z"
        # expiry: milliseconds from schema 16 (CookiePersistentStorage.cpp
        # case 15: UPDATE moz_cookies SET expiry = expiry * 1000), seconds before
        expiry = us(exp_iso) // 1000 if ver >= 16 else us(exp_iso) // 1000000
        cols = "id,originAttributes,name,value,host,path,expiry,lastAccessed,creationTime,isSecure,isHttpOnly"
        vals = [1, "", "token", "abc123", ".example.org", "/", expiry,
                us("2026-11-03T10:05:00.000001Z"), us("2026-11-03T10:00:00.000002Z"), 1, 0]
        if ver >= 17:
            cols += ",updateTime"
            vals.append(us("2026-11-03T10:05:00.000001Z"))
        con.execute(f"INSERT INTO moz_cookies({cols}) VALUES({','.join('?' * len(vals))})", vals)
        # a session cookie: expiry 0 is unset
        con.execute("INSERT INTO moz_cookies(id,originAttributes,name,value,host,path,expiry,lastAccessed,creationTime,isSecure,isHttpOnly) "
                    "VALUES(2,'','s','1','www.example.org','/',0,?,?,0,0)",
                    (us("2026-11-03T10:06:00Z"), us("2026-11-03T10:06:00Z")))
        con.close()
        ident = {"host": ".example.org", "name": "token"}
        truth.add(rel, A, "cookie_created", "file", us("2026-11-03T10:00:00.000002Z"), ident, {"value": "abc123"})
        truth.add(rel, A, "cookie_last_accessed", "file", us("2026-11-03T10:05:00.000001Z"), ident, {"value": "abc123"})
        truth.add(rel, A, "cookie_expires", "file", us(exp_iso), ident, {"value": "abc123"})
        if ver >= 17:
            truth.add(rel, A, "cookie_last_updated", "file", us("2026-11-03T10:05:00.000001Z"), ident, {})
        ident = {"host": "www.example.org", "name": "s"}
        truth.add(rel, A, "cookie_created", "file", us("2026-11-03T10:06:00Z"), ident, {})
        truth.add(rel, A, "cookie_last_accessed", "file", us("2026-11-03T10:06:00Z"), ident, {})


def make(out_dir, history_sql, web_data_sql):
    with open(history_sql, encoding="utf-8") as f:
        hist = f.read()
    with open(web_data_sql, encoding="utf-8") as f:
        webdata = f.read()
    shutil.rmtree(out_dir, ignore_errors=True)
    work = os.path.join(out_dir, "work")
    inp = os.path.join(out_dir, "input")
    os.makedirs(work)
    os.makedirs(inp)
    truth = Truth()
    chrome_history(work, inp, truth, hist)
    chrome_history_journal(work, inp, truth, hist)
    chrome_cookies(work, inp, truth)
    chrome_web_data(work, inp, truth, webdata)
    firefox_places(work, inp, truth)
    firefox_cookies(work, inp, truth)
    shutil.rmtree(work)
    with open(os.path.join(out_dir, "truth.json"), "w", encoding="utf-8") as f:
        json.dump({"events": truth.events}, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"make_synthetic: {len(truth.events)} expected events under {inp}")


def check(out_dir, wlp_out):
    with open(os.path.join(out_dir, "truth.json"), encoding="utf-8") as f:
        want = json.load(f)["events"]
    rels = {e["relative_path"] for e in want}
    got = []
    with open(os.path.join(wlp_out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            v = json.loads(line)
            if v["source"]["relative_path"] in rels:
                got.append(v)
    problems = []
    used = set()
    for w in want:
        hits = []
        for i, v in enumerate(got):
            a = v["source"]["artifact"]
            b = v.get(a, {})
            if (i in used or a != w["artifact"] or v["source"]["relative_path"] != w["relative_path"]
                    or b.get("kind") != w["kind"] or b.get("sqlite_view") != w["view"]
                    or v["time"].get("value") != w["time"]
                    or any(b.get(k) != x for k, x in w["ident"].items())):
                continue
            hits.append(i)
        if len(hits) != 1:
            problems.append(f"{len(hits)} events for {w}")
            continue
        i = hits[0]
        used.add(i)
        b = got[i][w["artifact"]]
        for k, x in w["values"].items():
            if b.get(k) != x:
                problems.append(f"{w['relative_path']} {w['kind']} {w['ident']}: {k} is {b.get(k)!r}, expected {x!r}")
        if bool(b.get("changed_between_views")) != w["changed"]:
            problems.append(f"{w['relative_path']} {w['kind']} {w['ident']}: changed_between_views is {b.get('changed_between_views')!r}")
    for i, v in enumerate(got):
        if i not in used:
            a = v["source"]["artifact"]
            problems.append(f"unexpected event: {v['source']['relative_path']} {v.get(a, {}).get('kind')} "
                            f"{v.get(a, {}).get('sqlite_view')} {v['time'].get('value')}")
    print(json.dumps({"expected": len(want), "found": len(used), "problems": problems}, indent=1, ensure_ascii=False))
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "make":
        make(sys.argv[2], sys.argv[3], sys.argv[4])
    elif len(sys.argv) == 4 and sys.argv[1] == "check":
        sys.exit(check(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)
