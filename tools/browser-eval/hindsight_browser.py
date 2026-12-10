"""Compare WLP's browser database events with Hindsight's for the same files
(test tooling only; Hindsight is a reference, never run or linked by WLP).

usage: python -I tools/browser-eval/hindsight_browser.py <wlp out dir> <input root>
           <hindsight python> <hindsight.py> <work dir> [--expect expected.json --name NAME]

Hindsight reads a browser profile directory and recognises its databases by
their file names, so every database WLP decoded is copied alone into
<work dir>/stage/<n>/ under the name the browser gives it (History, Cookies,
Web Data, places.sqlite, cookies.sqlite, with any -wal or -journal beside it)
and Hindsight runs once per directory with the browser forced (-b) and JSONL
output in UTC. Hindsight copies a database before opening it, so a WAL beside
it is applied.

Events are joined per file on (record identity, time in microseconds, time
meaning) and the values both tools carry are compared field by field. Every
event on either side ends up in exactly one named category; with --expect the
counts must equal the recorded ones for NAME and every category other than
matched must be explained there.
"""
import collections
import datetime
import json
import os
import shutil
import subprocess
import sys

DIFF_US = 11644473600 * 1000000  # 1601 to 1970 in microseconds

# WLP artifact -> (name the browser gives the file, Hindsight -b value)
STAGE = {
    "chromium_history": ("History", "Chrome"),
    "chromium_cookies": ("Cookies", "Chrome"),
    "chromium_autofill": ("Web Data", "Chrome"),
    "chromium_extension_activity": ("Extension Activity", "Chrome"),
    "firefox_places": ("places.sqlite", "Firefox"),
    "firefox_cookies": ("cookies.sqlite", "Firefox"),
    "firefox_downloads": ("downloads.sqlite", "Firefox"),
}

# Hindsight (data_type, timestamp_desc) -> WLP kind
KIND = {
    ("chrome:history:page_visited", "Last Visited Time"): "page_visited",
    ("chrome:history:file_downloaded", "File Downloaded"): "download_started",
    ("chrome:cookie:entry", "Creation Time"): "cookie_created",
    ("chrome:cookie:entry", "Last Access Time"): "cookie_last_accessed",
    # Hindsight labels both the created and the last-used row "Used Time"
    ("chrome:autofill:entry", "Used Time"): ("autofill_created", "autofill_last_used"),
    ("firefox:history:page_visited", "Last Visited Time"): "page_visited",
    ("firefox:history:file_downloaded", "File Downloaded"): "download_started",
    ("firefox:bookmark:entry", "Creation Time"): "bookmark_added",
    ("firefox:bookmark:folder", "Creation Time"): "bookmark_added",
    ("firefox:cookie:entry", "Creation Time"): "cookie_created",
    ("firefox:cookie:entry", "Last Access Time"): "cookie_last_accessed",
}


def us_of_iso(s):
    """Microseconds since 1970 from Hindsight's ISO 8601 datetime."""
    if not s:
        return None
    d = datetime.datetime.fromisoformat(s)
    if d.tzinfo is None:
        d = d.replace(tzinfo=datetime.timezone.utc)
    e = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    return (d - e) // datetime.timedelta(microseconds=1)


def norm_host(h):
    return h[1:] if isinstance(h, str) and h.startswith(".") else h


def wlp_ident(a, b, loc):
    r = b["record"]
    if a == "chromium_history" and r == "visit":
        return ("visit", b.get("visit_id"))
    if a == "chromium_history" and r == "download":
        return ("download", b.get("id"))
    if a in ("chromium_cookies", "firefox_cookies"):
        return ("cookie", norm_host(b.get("host_key", b.get("host"))), b.get("name"), b.get("path"))
    if a == "chromium_autofill":
        return ("autofill", b.get("name"), b.get("value"))
    if a == "firefox_places" and r == "visit":
        return ("visit", b.get("visit_id"))
    if a == "firefox_places" and r == "bookmark":
        return ("bookmark", b.get("title") or "", b.get("url"))
    if a == "firefox_places" and r == "download":
        return ("download", b.get("place_id"))
    return (r, loc.get("rowid"))


def hs_ident(e):
    dt = e["data_type"]
    if dt.endswith("history:page_visited"):
        return ("visit", e.get("visit_id"))
    if dt.endswith("history:file_downloaded"):
        return ("download", e.get("download_id"))
    if dt.endswith("cookie:entry"):
        host = e.get("host")
        if host is None and e.get("url"):
            host = e["url"].split("://", 1)[-1]
        return ("cookie", norm_host(host), e.get("cookie_name"), e.get("path"))
    if dt.endswith("autofill:entry"):
        return ("autofill", e.get("field_name"), e.get("value"))
    if dt.startswith("firefox:bookmark"):
        # Hindsight's rows carry no bookmark id
        return ("bookmark", e.get("name") or "", e.get("url"))
    return ("?",)


def bool_of(v):
    if isinstance(v, str):
        return v.lower() == "true"
    return None if v is None else bool(v)


def field_checks(a, b, e):
    dt = e["data_type"]
    out = []
    if dt == "chrome:history:page_visited":
        out += [
            ("url", b.get("url"), e.get("url")),
            ("title", b.get("title") or "", e.get("title") or ""),
            ("visit_count", b.get("visit_count"), e.get("visit_count")),
            ("typed_count", b.get("typed_count"), e.get("typed_count")),
            ("transition", b.get("transition"), e.get("transition")),
            ("from_visit", b.get("from_visit"), e.get("from_visit")),
            ("hidden", bool(b.get("hidden")), bool_of(e.get("url_hidden"))),
        ]
    elif dt == "chrome:history:file_downloaded":
        out += [
            ("url", (b.get("url_chain") or [b.get("url")])[-1], e.get("url")),
            ("received_bytes", b.get("received_bytes"), e.get("received_bytes")),
            ("total_bytes", b.get("total_bytes"), e.get("total_bytes")),
            ("state", b.get("state"), e.get("state")),
            ("target", b.get("target_path", b.get("full_path")), e.get("target_path", e.get("full_path"))),
        ]
        for k in ("danger_type", "interrupt_reason", "opened"):
            if k in b and k in e:
                out.append((k, b.get(k), e.get(k)))
        # Hindsight writes end_time 0 as 1970-01-01; WLP writes no event for it
        he = us_of_iso(e.get("end_time"))
        out.append(("end_time", b["_times"].get("download_finished"), he or None))
    elif dt in ("chrome:cookie:entry", "firefox:cookie:entry"):
        out += [
            ("value", b.get("value"), e.get("data")),
            ("secure", bool(b.get("is_secure", b.get("secure", b.get("isSecure")))), bool_of(e.get("secure"))),
            ("httponly", bool(b.get("is_httponly", b.get("httponly", b.get("isHttpOnly")))), bool_of(e.get("httponly"))),
        ]
        # compared on every row: a missing value on one side is a difference
        # (Hindsight writes the 1601 or 1970 epoch for an unset Chromium
        # expiry; both mean "not set", as WLP's absent expiry does)
        hx = us_of_iso(e.get("expires_utc"))
        if hx in (0, -DIFF_US):
            hx = None
        out.append(("expires_utc", b["_times"].get("cookie_expires"), hx))
    elif dt == "chrome:autofill:entry":
        out.append(("count", b.get("count"), e.get("usage_count")))
    elif dt == "firefox:history:page_visited":
        out += [
            ("url", b.get("url"), e.get("url")),
            ("title", b.get("title") or "", e.get("title") or ""),
            ("visit_count", b.get("visit_count"), e.get("visit_count")),
            ("typed", b.get("typed"), e.get("typed_count")),
            ("visit_type", b.get("visit_type"), e.get("transition")),
            ("from_visit", b.get("from_visit"), e.get("from_visit")),
        ]
    elif dt == "firefox:history:file_downloaded":
        # Hindsight's end_time is the destinationFileURI annotation's
        # lastModified (or the start when that is 0), not metaData endTime
        lm = b.get("lastModified")
        out += [
            ("url", b.get("url"), e.get("url")),
            ("end_time", lm if lm else b["_times"].get("download_started"), us_of_iso(e.get("end_time"))),
        ]
    elif dt.startswith("firefox:bookmark"):
        out.append(("type", b.get("type"), 1 if dt == "firefox:bookmark:entry" else 2))
        out.append(("parent_folder", b.get("parent_title") or "", e.get("parent_folder") or ""))
        if dt == "firefox:bookmark:folder":
            lm = b["_times"].get("bookmark_modified")
            out.append(("date_modified", lm if lm else b["_times"].get("bookmark_added"), us_of_iso(e.get("date_modified"))))
    return out


def stage(out_dir, root, work):
    """Copy every database WLP decoded into its own directory under its
    browser name; return [(rel, stage dir, browser)]."""
    with open(os.path.join(out_dir, "manifest.json"), encoding="utf-8") as f:
        man = json.load(f)
    staged = []
    shutil.rmtree(os.path.join(work, "stage"), ignore_errors=True)
    for ent in man["files"]:
        a = ent.get("artifact")
        if a not in STAGE or not ent.get("disposition", "").startswith(("parsed", "partial")):
            continue
        name, browser = STAGE[a]
        rel = ent["relative_path"]
        d = os.path.join(work, "stage", str(len(staged)))
        os.makedirs(d)
        src = os.path.join(root, rel)
        shutil.copyfile(src, os.path.join(d, name))
        for suf in ("-wal", "-journal"):
            if os.path.exists(src + suf):
                shutil.copyfile(src + suf, os.path.join(d, name + suf))
        staged.append((rel, a, d, browser))
    return staged


def run_hindsight(py, hs, staged, work):
    out = []
    for i, (rel, a, d, browser) in enumerate(staged):
        o = os.path.join(work, "hs", str(i))
        os.makedirs(os.path.dirname(o), exist_ok=True)
        cmd = [py, "-I", hs, "-i", d, "-b", browser, "-o", o, "-f", "jsonl", "-t", "UTC",
               "-l", o + ".log", "--temp_dir", os.path.join(work, "tmp"), "--progress", "none"]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(f"hindsight failed on {rel}:\n{r.stdout}\n{r.stderr}\n")
            raise SystemExit(2)
        rows = []
        if os.path.exists(o + ".jsonl"):
            with open(o + ".jsonl", encoding="utf-8") as f:
                rows = [json.loads(l) for l in f if l.strip()]
        # what Hindsight said it could not read (its log, levels E and W)
        failed = []
        if os.path.exists(o + ".log"):
            with open(o + ".log", encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = line.split(" | ", 2)
                    if len(m) == 3 and m[1] in ("E", "W"):
                        msg = m[2].strip().lstrip("- ")
                        if msg.startswith(("Could not query", "Bookmark records: could not be read")):
                            failed.append(msg)
        out.append((rel, a, rows, failed))
    return out


def why_wlp_only(a, b, kind, failed):
    """Why Hindsight has no row for this WLP event (Hindsight 2026.11 source,
    pyhindsight/browsers/chrome.py and firefox.py)."""
    r = b["record"]
    t = b["_times"]
    if a == "chromium_extension_activity":
        return "Hindsight does not read Extension Activity"
    if a == "firefox_downloads":
        return "Hindsight does not read the legacy downloads.sqlite (moz_downloads)"
    if r == "bookmark_annotation":
        return "Hindsight does not read moz_items_annos"
    if r == "bookmark_deleted":
        return "Hindsight does not read moz_bookmarks_deleted"
    if b.get("sqlite_view") == "file_superseded_by_wal":
        return "Hindsight reads the database as the browser would, with the WAL applied; this is what the file alone held before a committed WAL transaction changed or deleted it"
    if b.get("sqlite_view") == "file_uncommitted":
        return "Hindsight reads the database as the browser would, with the hot journal rolled back; this is an uncommitted change left in the file"
    if kind == "cookie_last_updated":
        return "Hindsight writes no row for a cookie's last update time"
    if a == "firefox_cookies" and any(f.startswith("Could not query cookies") for f in failed):
        return "Hindsight could not query the file: " + next(f for f in failed if f.startswith("Could not query cookies"))
    if r == "bookmark" and failed and any(f.startswith("Bookmark records") for f in failed):
        return "Hindsight could not read the file's bookmarks: " + next(f for f in failed if f.startswith("Bookmark records"))
    if kind == "cookie_expires":
        return "Hindsight carries the expiry as a field of the created and accessed rows (compared there)"
    if kind == "cookie_last_accessed" and t.get("cookie_last_accessed") == t.get("cookie_created"):
        return "Hindsight writes no accessed row when last access equals creation"
    if kind == "autofill_last_used" and (b.get("count") or 0) <= 1:
        return "Hindsight writes a last-used row only when count > 1"
    if a == "chromium_history" and kind == "download_finished":
        return "Hindsight carries end_time as a field of the download row (compared there)"
    if a == "firefox_places" and kind == "download_finished":
        return "Hindsight does not read the downloads/metaData endTime (its end_time is the annotation's lastModified, compared on the download row)"
    if r == "bookmark" and kind == "bookmark_modified":
        return "Hindsight writes no modified row (a folder carries date_modified, compared on the added row)"
    if r == "bookmark" and b.get("type") == 3:
        return "Hindsight skips separators (type 3)"
    if r == "bookmark" and b.get("type") == 2 and not b.get("parent"):
        return "Hindsight skips the root folder (parent 0)"
    return "unexplained"


def main():
    args = sys.argv[1:]
    expect = name = None
    if "--expect" in args:
        i = args.index("--expect")
        expect = args[i + 1]
        del args[i : i + 2]
    if "--name" in args:
        i = args.index("--name")
        name = args[i + 1]
        del args[i : i + 2]
    out_dir, root, py, hs, work = args
    root = os.path.abspath(root)
    work = os.path.abspath(work)

    cats = collections.Counter()
    examples = {}

    def note(c, ex=None):
        cats[c] += 1
        if ex is not None and c not in examples:
            examples[c] = ex

    staged = stage(out_dir, root, work)
    results = run_hindsight(py, hs, staged, work)

    wlp = collections.defaultdict(list)
    with open(os.path.join(out_dir, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            v = json.loads(line)
            a = v["source"]["artifact"]
            if a not in STAGE:
                continue
            b = v[a]
            ft = v["time"].get("filetime")
            t = None if ft is None else (ft // 10) - DIFF_US
            # the expiry as a time, for the cookie comparison
            key = (v["source"]["relative_path"], a, b["kind"], wlp_ident(a, b, v["locator"]), t)
            wlp[key].append(v)
    # every time of a row, by kind, so a time Hindsight carries as a field
    # can be compared with the event WLP wrote for it
    times = collections.defaultdict(dict)

    def rowkey(rel, a, v):
        return (rel, a, v["locator"]["table"], v["locator"]["rowid"], v[a]["sqlite_view"])

    for (rel, a, kind, ident, t), vs in wlp.items():
        for v in vs:
            times[rowkey(rel, a, v)][kind] = t
    for (rel, a, kind, ident, t), vs in wlp.items():
        for v in vs:
            v[a]["_times"] = times[rowkey(rel, a, v)]

    hs_rows = 0
    failed_by_rel = {}
    for rel, a, rows, failed in results:
        failed_by_rel[rel] = failed
        for e in rows:
            k = (e.get("data_type"), e.get("timestamp_desc"))
            if not e.get("parser", "").startswith("hindsight/"):
                note(f"hindsight_only: plugin output {e.get('parser')}")
                continue
            hs_rows += 1
            if k not in KIND:
                note(f"hindsight_only: {k[0]} {k[1]}", {"file": rel, "message": e.get("message")})
                continue
            kinds = KIND[k] if isinstance(KIND[k], tuple) else (KIND[k],)
            t = us_of_iso(e.get("datetime"))
            cands = None
            for kind in kinds:
                key = (rel, a, kind, hs_ident(e), t)
                cands = wlp.get(key)
                if cands and any(not c.get("_matched") for c in cands):
                    break
            if not cands:
                near = [kk for kk in wlp if kk[:4] == key[:4]]
                if near:
                    note(f"time_differs: {k[0]} {k[1]}", {"file": rel, "hindsight_us": t, "wlp_us": [kk[4] for kk in near], "ident": list(key[3])})
                else:
                    note(f"hindsight_only: {k[0]} {k[1]}", {"file": rel, "ident": list(key[3]), "t": t})
                continue
            free = [c for c in cands if not c.get("_matched")] or cands

            def diffs_of(c):
                return [(n, w, h) for n, w, h in field_checks(a, c[a], e) if w != h]

            pick = next((c for c in free if not diffs_of(c)), free[0])
            ds = diffs_of(pick)
            if ds:
                for n, w, h in ds:
                    note(f"field_differs: {k[0]} {n}", {"wlp": w, "hindsight": h, "file": rel})
            elif pick.get("_matched"):
                note(f"matched_again: {k[0]} {k[1]}", {"file": rel})
            else:
                note("matched: every compared field equal")
            pick["_matched"] = pick.get("_matched", 0) + 1

    for (rel, a, kind, ident, t), vs in wlp.items():
        for v in vs:
            if v.get("_matched"):
                continue
            b = v[a]
            why = why_wlp_only(a, b, kind, failed_by_rel.get(rel, []))
            note(f"wlp_only: {a} {b['record']} {kind}: {why}", {"file": rel, "ident": list(ident), "t": t})

    result = {"categories": dict(sorted(cats.items())), "hindsight_rows": hs_rows,
              "files": [r for r, _, _, _ in staged],
              "hindsight_could_not_read": {r: f for r, f in failed_by_rel.items() if f}, "examples": examples}
    rc = 0
    if expect:
        with open(expect, encoding="utf-8") as f:
            exp = json.load(f)[name]
        want = exp["counts"]
        result["count_differences"] = {
            c: {"expected": want.get(c, 0), "got": cats.get(c, 0)}
            for c in sorted(set(want) | set(cats))
            if want.get(c, 0) != cats.get(c, 0)
        }
        result["unexplained"] = sorted(c for c in cats if c not in exp.get("explanations", {}) and c != "matched: every compared field equal")
        if result["count_differences"] or result["unexplained"]:
            rc = 1
    json.dump(result, sys.stdout, indent=1, ensure_ascii=False, default=str)
    sys.stdout.write("\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
