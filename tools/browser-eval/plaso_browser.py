"""Compare WLP's browser database events with Plaso's for the same files (test
tooling only; Plaso is a reference, never run or linked by WLP).

usage: python -I tools/browser-eval/plaso_browser.py <wlp out dir> <plaso json_line> <input root>
           [--expect expected.json --name NAME]

<plaso json_line> is `psort -a -o json_line` output of a log2timeline run with
the SQLite browser plugins (chrome_8_history, chrome_27_history,
chrome_17_cookies, chrome_66_cookies, chrome_autofill,
chrome_extension_activity, firefox_history, firefox_downloads,
firefox_118_downloads, firefox_2_cookies, firefox_10_cookies) over <input
root>, the directory WLP read.

Events are joined per file and record on (record identity, time in
microseconds, time meaning). Plaso attributes the events it read with a WAL
applied to the -wal file; they are joined to the database's events whose
sqlite_view includes the WAL. For every joined pair the values both tools
carry are compared field by field. Every event on either side ends up in
exactly one named category; with --expect the counts must equal the recorded
ones for NAME and every category must be explained there.
"""
import collections
import json
import os
import sys

DIFF_US = 11644473600 * 1000000  # 1601 to 1970 in microseconds

# Plaso (data_type, timestamp_desc) -> (WLP artifact, WLP kind)
KIND = {
    ("chrome:history:page_visited", "Last Visited Time"): ("chromium_history", "page_visited"),
    ("chrome:history:file_downloaded", "Start Time"): ("chromium_history", "download_started"),
    ("chrome:history:file_downloaded", "End Time"): ("chromium_history", "download_finished"),
    ("chrome:cookie:entry", "Creation Time"): ("chromium_cookies", "cookie_created"),
    ("chrome:cookie:entry", "Last Access Time"): ("chromium_cookies", "cookie_last_accessed"),
    ("chrome:cookie:entry", "Expiration Time"): ("chromium_cookies", "cookie_expires"),
    ("chrome:autofill:entry", "Creation Time"): ("chromium_autofill", "autofill_created"),
    ("chrome:autofill:entry", "Last Used Time"): ("chromium_autofill", "autofill_last_used"),
    ("chrome:extension_activity:activity_log", "Recorded Time"): ("chromium_extension_activity", "extension_activity"),
    ("firefox:places:page_visited", "Last Visited Time"): ("firefox_places", "page_visited"),
    ("firefox:places:bookmark", "Added Time"): ("firefox_places", "bookmark_added"),
    ("firefox:places:bookmark", "Content Modification Time"): ("firefox_places", "bookmark_modified"),
    ("firefox:places:bookmark_folder", "Added Time"): ("firefox_places", "bookmark_added"),
    ("firefox:places:bookmark_folder", "Content Modification Time"): ("firefox_places", "bookmark_modified"),
    ("firefox:places:bookmark_annotation", "Added Time"): ("firefox_places", "bookmark_annotation_added"),
    ("firefox:places:bookmark_annotation", "Content Modification Time"): ("firefox_places", "bookmark_annotation_modified"),
    ("firefox:cookie:entry", "Creation Time"): ("firefox_cookies", "cookie_created"),
    ("firefox:cookie:entry", "Last Access Time"): ("firefox_cookies", "cookie_last_accessed"),
    ("firefox:cookie:entry", "Expiration Time"): ("firefox_cookies", "cookie_expires"),
    ("firefox:downloads:download", "Start Time"): (None, "download_started"),
    ("firefox:downloads:download", "End Time"): (None, "download_finished"),
}


def wlp_ident(a, b):
    """The record identity both tools carry, from a WLP event body."""
    r = b["record"]
    if a == "chromium_history" and r == "visit":
        return ("url_id", b.get("url_id"))
    if a == "chromium_history" and r == "download":
        return ("id", b.get("id"))
    if a == "chromium_cookies":
        return ("cookie", b.get("host_key"), b.get("name"), b.get("path"))
    if a == "chromium_autofill":
        return ("autofill", b.get("name"), b.get("value"))
    if a == "chromium_extension_activity":
        return ("rowid",)  # filled from the locator
    if a == "firefox_places" and r == "visit":
        return ("id", b.get("visit_id"))
    if a == "firefox_places" and r in ("bookmark", "bookmark_annotation"):
        return ("id", b.get("id"))
    if a == "firefox_places" and r == "bookmark_deleted":
        return ("guid", b.get("guid"))
    if a == "firefox_places" and r == "download":
        return ("download", b.get("url"), b.get("destination_uri"))
    if a == "firefox_cookies":
        return ("cookie", b.get("host"), b.get("name"), b.get("path"))
    if a == "firefox_downloads":
        return ("id", b.get("id"))
    return ("?",)


def plaso_ident(e, art):
    dt = e["data_type"]
    if dt == "chrome:history:page_visited":
        return ("url_id", e.get("offset"))
    if dt == "chrome:history:file_downloaded":
        return ("id", e.get("offset"))
    if dt == "chrome:cookie:entry":
        # Plaso keeps host_key in hostname with its leading dot removed and
        # rebuilds the URL; the URL's scheme says whether a dot was there? No:
        # compare on the dotless host and match WLP's host_key the same way.
        return ("cookie", e.get("hostname"), e.get("cookie_name"), e.get("path"))
    if dt == "chrome:autofill:entry":
        return ("autofill", e.get("field_name"), e.get("value"))
    if dt == "chrome:extension_activity:activity_log":
        return ("rowid", e.get("activity_id"))
    if dt == "firefox:places:page_visited":
        return ("id", e.get("offset"))
    if dt.startswith("firefox:places:bookmark"):
        return ("id", e.get("offset"))
    if dt == "firefox:cookie:entry":
        return ("cookie", e.get("hostname"), e.get("cookie_name"), e.get("path"))
    if dt == "firefox:downloads:download":
        if art == "firefox_places":
            return ("download", e.get("url"), e.get("full_path"))
        return ("id", e.get("offset"))
    return ("?",)


def norm_host(h):
    return h[1:] if isinstance(h, str) and h.startswith(".") else h


def rel_of(path, root):
    p = path[3:] if path.startswith("OS:") else path
    return os.path.relpath(p, root).replace(os.sep, "/")


def field_checks(art, rec, b, e):
    """(name, wlp value, plaso value) for the values both carry."""
    out = []
    dt = e["data_type"]
    if dt == "chrome:history:page_visited":
        out += [
            ("url", b.get("url"), e.get("url")),
            ("title", b.get("title"), e.get("title")),
            ("visit_count", b.get("visit_count"), e.get("visit_count")),
            ("typed_count", b.get("typed_count"), e.get("typed_count")),
            ("hidden", bool(b.get("hidden")), e.get("url_hidden")),
            ("transition_core", b.get("transition_core"), e.get("page_transition_type")),
            ("visit_source", b.get("visit_source"), e.get("visit_source")),
            (
                "from_visit",
                (f"{b['from_url']} ({b.get('from_title') or ''})" if b.get("from_url") else ""),
                e.get("from_visit") or "",
            ),
        ]
    elif dt == "chrome:history:file_downloaded":
        out += [
            ("full_path", b.get("target_path", b.get("full_path")), e.get("full_path")),
            ("received_bytes", b.get("received_bytes"), e.get("received_bytes")),
            ("total_bytes", b.get("total_bytes"), e.get("total_bytes")),
            ("state", b.get("state"), e.get("state")),
            ("danger_type", b.get("danger_type"), e.get("danger_type")),
            ("interrupt_reason", b.get("interrupt_reason"), e.get("interrupt_reason")),
            ("opened", b.get("opened"), e.get("opened")),
        ]
        chain = b.get("url_chain")
        if chain is not None:
            out.append(("url_in_chain", True, e.get("url") in chain))
        else:
            out.append(("url", b.get("url"), e.get("url")))
    elif dt in ("chrome:cookie:entry", "firefox:cookie:entry"):
        out += [
            ("value", b.get("value"), e.get("data")),
            ("httponly", bool(b.get("httponly", b.get("isHttpOnly"))), e.get("httponly")),
            ("secure", bool(b.get("secure", b.get("isSecure"))), e.get("secure")),
        ]
        if dt == "chrome:cookie:entry" and "persistent" in b:
            out.append(("persistent", bool(b.get("persistent")), e.get("persistent")))
    elif dt == "chrome:autofill:entry":
        out.append(("count", b.get("count"), e.get("usage_count")))
    elif dt == "chrome:extension_activity:activity_log":
        for k in ("extension_id", "action_type", "api_name", "args", "page_url", "page_title", "arg_url", "other"):
            out.append((k, b.get(k), e.get(k)))
    elif dt == "firefox:places:page_visited":
        out += [
            ("url", b.get("url"), e.get("url")),
            ("title", b.get("title"), e.get("title")),
            ("visit_count", b.get("visit_count"), e.get("visit_count")),
            ("typed", b.get("typed"), e.get("typed")),
            ("hidden", b.get("hidden"), e.get("hidden")),
            ("visit_type", b.get("visit_type"), e.get("visit_type")),
            ("host", b.get("host"), e.get("hostname")),
            # Plaso writes "<url> (<host of that url>)"; WLP keeps the URL
            ("from_visit", b.get("from_url") or "", (e.get("from_visit") or "").rsplit(" (", 1)[0]),
        ]
    elif dt == "firefox:places:bookmark":
        out += [
            ("url", b.get("url"), e.get("url")),
            ("title", b.get("title"), e.get("title")),
            ("places_title", b.get("places_title"), e.get("places_title")),
            ("type", b.get("type"), e.get("bookmark_type")),
            ("visit_count", b.get("visit_count"), e.get("visit_count")),
        ]
    elif dt == "firefox:places:bookmark_folder":
        out.append(("title", b.get("title") or "N/A", e.get("title")))
    elif dt == "firefox:places:bookmark_annotation":
        out += [
            ("content", b.get("content"), e.get("content")),
            ("title", b.get("bookmark_title"), e.get("title")),
            ("url", b.get("url"), e.get("url")),
        ]
    elif dt == "firefox:downloads:download" and art == "firefox_downloads":
        out += [
            ("url", b.get("source"), e.get("url")),
            ("full_path", b.get("target"), e.get("full_path")),
            ("name", b.get("name"), e.get("name")),
            ("received_bytes", b.get("currBytes"), e.get("received_bytes")),
            ("total_bytes", b.get("maxBytes"), e.get("total_bytes")),
            ("mime_type", b.get("mimeType"), e.get("mime_type")),
            ("referrer", b.get("referrer"), e.get("referrer")),
            ("temporary_location", b.get("tempPath"), e.get("temporary_location")),
        ]
    elif dt == "firefox:downloads:download":
        md = b.get("metadata") if isinstance(b.get("metadata"), dict) else {}
        out += [
            ("title", b.get("title"), e.get("name")),
            ("state", md.get("state"), e.get("download_state")),
            ("deleted", md.get("deleted"), e.get("deleted")),
            ("file_size", md.get("fileSize", 0), e.get("total_bytes")),
        ]
    return out


def why_wlp_only(a, b, kind, plaso_read_record_type):
    """The reason Plaso has no event for this WLP event, where it can be told
    from the record itself (Plaso 20261027 source, plaso/parsers/
    sqlite_plugins); the expected-differences file traces each to its line."""
    r = b["record"]
    if r == "bookmark_deleted":
        return "moz_bookmarks_deleted, which Plaso does not read"
    if a == "firefox_cookies" and kind == "cookie_expires":
        return "expiry in milliseconds (cookies schema 16 and later), which Plaso reads as seconds (its event is under time_differs)"
    if not plaso_read_record_type:
        return f"Plaso wrote no {r} events for this file"
    if r == "bookmark" and b.get("type") == 3:
        return "bookmark separator (type 3), which firefox_history does not read"
    if r == "bookmark_annotation" and b.get("url") is None:
        return "annotation of a bookmark with no moz_places row, which firefox_history's inner join drops"
    if a == "chromium_history" and r == "download" and kind == "download_finished" and "full_path" in b:
        return "end_time of a downloads table before schema 27, which chrome_8_history does not select"
    if kind == "cookie_last_updated":
        return "last update time, which Plaso's cookie plugins do not read"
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
    out_dir, plaso_path, root = args
    root = os.path.abspath(root)

    cats = collections.Counter()
    examples = {}

    def note(c, ex=None):
        cats[c] += 1
        if ex is not None and c not in examples:
            examples[c] = ex

    # WLP events, by (rel, artifact, kind, ident, time_us)
    wlp = collections.defaultdict(list)
    arts = {}
    with open(os.path.join(out_dir, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            v = json.loads(line)
            a = v["source"]["artifact"]
            if not a.startswith(("chromium_", "firefox_")):
                continue
            b = v[a]
            rel = v["source"]["relative_path"]
            arts[rel] = a
            ident = wlp_ident(a, b)
            if ident == ("rowid",):
                ident = ("rowid", v["locator"]["rowid"])
            if ident[0] == "cookie":
                ident = ("cookie", norm_host(ident[1])) + ident[2:]
            ft = v["time"].get("filetime")
            t_us = None if ft is None else (ft // 10) - DIFF_US
            wlp[(rel, a, b["kind"], ident, t_us)].append(v)

    plaso_rows = 0
    unmatched_plaso = []
    with open(plaso_path, encoding="utf-8") as f:
        for line in f:
            e = json.loads(line)
            k = (e["data_type"], e["timestamp_desc"])
            if e["data_type"].startswith("cookie:google:analytics"):
                note("plaso_only: Google Analytics cookie plugin event (Plaso parses __utma/__utmb/__utmz values; WLP keeps the raw cookie)")
                continue
            plaso_rows += 1
            rel = rel_of(e.get("display_name") or e.get("filename", ""), root)
            via_wal = rel.endswith("-wal")
            if via_wal:
                rel = rel[: -len("-wal")]
            if k not in KIND:
                note(f"plaso_only: unmapped {k}", e.get("message"))
                continue
            art, kind = KIND[k]
            art = art or arts.get(rel)
            if e.get("date_time", {}).get("__class_name__") == "NotSet":
                note("plaso_only: Plaso event for a time that is not set (WLP writes no event for an unset time)")
                continue
            ident = plaso_ident(e, art)
            if ident[0] == "cookie":
                ident = ("cookie", norm_host(ident[1])) + ident[2:]
            key = (rel, art, kind, ident, e["timestamp"])
            cands = wlp.get(key)
            if not cands:
                unmatched_plaso.append((key, e))
                continue
            # Prefer a WLP event from the same view family that is not yet
            # paired. Plaso keeps urls.id but not visits.id, so two visits of
            # one URL in the same microsecond share a key: pair them by their
            # values, then by order.
            want = ("file_and_wal", "wal") if via_wal else ("file", "file_and_wal", "file_superseded_by_wal", "file_and_journal", "file_uncommitted")
            pool = [c for c in cands if c[art]["sqlite_view"] in want] or cands
            free = [c for c in pool if not c.get("_matched")] or pool

            def diffs_of(c):
                b = c[art]
                return [(n, w, p) for n, w, p in field_checks(art, b["record"], b, e) if w != p]

            pick = next((c for c in free if not diffs_of(c)), free[0])
            diffs = diffs_of(pick)
            if diffs:
                for n, w, p in diffs:
                    note(f"field_differs: {e['data_type']} {n}", {"wlp": w, "plaso": p, "file": rel})
            elif pick.get("_matched"):
                # firefox_2_cookies and firefox_10_cookies both accept the same
                # moz_cookies table, so Plaso writes each cookie time twice
                note("matched_again: second Plaso event for one WLP event (firefox_2_cookies and firefox_10_cookies both read the file)")
            else:
                note("matched: every compared field equal")
            pick.setdefault("_matched", 0)
            pick["_matched"] += 1

    for key, e in unmatched_plaso:
        rel, art, kind, ident, t = key
        # same record and meaning, another time: say what differs
        near = [k for k in wlp if k[:4] == key[:4]]
        if near:
            note(f"time_differs: {e['data_type']} {e['timestamp_desc']}", {"plaso_us": t, "wlp_us": [k[4] for k in near], "file": rel})
        else:
            note(f"plaso_only: {e['data_type']} {e['timestamp_desc']}", {"file": rel, "ident": list(ident), "t": t})

    # what Plaso wrote per file and record type, to say why it has no event
    plaso_has = collections.Counter()
    for (rel, a, kind, ident, t), vs in wlp.items():
        for v in vs:
            if v.get("_matched"):
                plaso_has[(rel, v[a]["record"])] += 1
    for key, vs in wlp.items():
        for v in vs:
            if v.get("_matched"):
                continue
            rel, a, kind, ident, t = key
            b = v[a]
            why = why_wlp_only(a, b, kind, plaso_has[(rel, b["record"])] > 0)
            if why.startswith("Plaso wrote no "):
                why += f" ({rel})"
            note(f"wlp_only: {a} {b['record']} {kind} ({b['sqlite_view']}): {why}", {"file": rel, "ident": list(ident), "t": t})

    result = {"categories": dict(sorted(cats.items())), "plaso_events": plaso_rows, "examples": examples}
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
        result["unexplained"] = sorted(c for c in cats if c not in exp.get("explanations", {}) and not c.startswith("matched"))
        if result["count_differences"] or result["unexplained"]:
            rc = 1
    json.dump(result, sys.stdout, indent=1, ensure_ascii=False, default=str)
    sys.stdout.write("\n")
    return rc


if __name__ == "__main__":
    sys.exit(main())
