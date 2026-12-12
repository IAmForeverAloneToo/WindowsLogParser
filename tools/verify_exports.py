"""Independent check of WLP's l2tcsv and body file exports (test tooling, not used by WLP).

usage: python -I tools/verify_exports.py <output-dir> [--require l2tcsv,bodyfile]

Written separately from WLP's own read-back (src/export). For every export
the manifest lists, it reads the export and timeline.jsonl side by side and
checks, row by row:
  - l2tcsv: the exact 17-field Plaso header; 17 comma-separated fields per row;
    date/time computed here with Python's datetime from the event's FILETIME
    (whole seconds, rounded toward the past), timezone "UTC"; the
    "00/00/0000", "--:--:--", "-" placeholders and a "no valid time" note
    exactly when the time is not valid; a time still in local time (no zone to
    convert it) in neither export, counted as local_time_not_converted; MACB as the artifact's mapping
    defines it (docs/exports.md, docs/shell-artifacts.md, docs/browser.md); filename = relative path; inode; version 2;
    extra starting with source_id, then relative_path, evidence_instance,
    artifact and every locator key=value, time_utc at full precision
  - body file: 11 '|'-separated fields, the name decoded from %XX as mactime
    does (control characters are '^' and backslashes '/', as TSK's fls writes them); the time in exactly the MACB columns; seconds computed here; name
    carrying the relative path, locator, full time and source ID; one line per
    event with a valid time from 1970-01-01T00:00:01Z on, and no line
    otherwise (counted by reason)
  - per-file row counts (and skipped events) equal manifest files[].events
    and the export's skipped_by_source; SHA-256 and line count equal the manifest
Prints a JSON summary; exit status 1 on any failure.
"""
import collections
import datetime
import hashlib
import json
import os
import sys

UNIX = datetime.datetime(1970, 1, 1)
L2T_HEADER = "date,time,timezone,MACB,source,sourcetype,type,user,host,short,desc,version,filename,inode,notes,format,extra"


def clean(s):
    """Plaso's replacements inside a field (commas, line breaks), plus control characters."""
    return "".join(" " if (c in ",\r\n" or ord(c) < 0x20 or ord(c) == 0x7F) else c for c in s)


def sanitize(s):
    out = []
    for c in s:
        if c in ",\r\n" or ord(c) < 0x20 or ord(c) == 0x7F:
            out.append(" ")
        else:
            out.append(c)
    s = "".join(out)
    if len(s) > 1 and s[0] in "=+-@":
        s = "'" + s
    return s


def caret(s):
    """Control characters as TSK's fls (and WLP's body file) write them."""
    return "".join("^" if (ord(c) < 0x20 or 0x7F <= ord(c) < 0xA0) else c for c in s).replace("\\", "/")


def floor_seconds(filetime):
    # 100 ns ticks since 1601 -> seconds since 1970, toward the past
    return (filetime - 116444736000000000) // 10000000


def expected_macb(o):
    a = o["source"]["artifact"]
    if o["time"]["status"] != "valid":
        return "...."
    if a == "mft":
        return o["event"]["macb"]
    if a == "evtx":
        w = o.get("written_time") or {}
        same = (o["time"]["status"] == "valid" and w.get("status") == "valid"
                and w.get("filetime") == o["time"]["filetime"])
        return "M..B" if same else "...B"
    if a == "usn":
        return "..C."
    if a == "registry_hive":
        # key_last_write, and the value parsers' times (docs/exports.md)
        return REGISTRY_FIELD_MACB.get(o["time"]["field"], "....")
    if a == "prefetch":
        b = o["prefetch"]
        if b["kind"] == "volume_created":
            return "...B"
        # Plaso: "Last Time Executed" is .A..; "Previous Last Time Executed" has no letter
        return ".A.." if b["run_slot"] == 0 else "...."
    if a == "recycle_bin":
        return "M..."  # Plaso: "Content Deletion Time"
    # The text logs and Defender history, by the description Plaso's parsers
    # give each time and Plaso's output mediator (GetMACBRepresentation):
    # "Last Time Executed" and "Start Time" are .A.., "Added Time" ...B,
    # "Content Modification Time" M..., anything else no letter.
    if a == "pca":
        return ".A.."  # Last Time Executed
    if a == "setupapi":
        return "...B" if o["setupapi"]["kind"] == "section_start" else "...."  # Added / End / boot session
    if a == "firewall_log":
        return "M..."  # Content Modification Time
    if a == "powershell_transcript":
        return "...." if o["powershell_transcript"]["kind"] == "transcript_end" else ".A.."  # End / Start Time
    if a == "defender_detection":
        return "...."  # Recorded, Initial Detection, Last Threat Status Change, Remediation Time
    if a == "srum":
        # Plaso's SRUM plugin: "Recorded Time" (no letter) and "Last
        # Connection Time" (.A..); WLP's "Start Time" is .A.., "End Time" and
        # EventTimestamp no letter (docs/srum.md)
        return ".A.." if o["srum"]["event"] in ("ConnectStartTime", "StartTime") else "...."
    if a == "etl":
        # WLP's own rows (Plaso has no ETL parser, docs/etl.md): the trace's
        # "Start Time" is .A.., "End Time" and a record's "Recorded Time"
        # carry no letter, under the mediator rules above
        return ".A.." if o["etl"]["kind"] == "trace_start" else "...."
    if a == "outlook_pst":
        # docs/pst.md: "Creation Time" ...B, "Content Modification Time"
        # M...; "Sent Time", "Scheduled to start/end" and the delivery time
        # have no letter under Plaso's mediator rules
        return {"created": "...B", "modified": "M..."}.get(o["outlook_pst"]["kind"], "....")
    if a in BROWSER_KIND_MACB_ARTIFACTS:
        # by the time description Plaso's browser plugins give each time
        # (docs/browser.md), under the mediator rules above; "Last Visited
        # Time" and "Last Access Time" are .A.., "Creation Time" ...B,
        # "Content Deletion Time" M..., expiry, end, last used, last update
        # and recorded times no letter
        return BROWSER_KIND_MACB.get(o[a]["kind"], "....")
    if a == "windows_timeline":
        # docs/windows-sqlite.md: Plaso's "Start Time" is .A.., "Creation
        # Time" (ActivityOperation CreatedTime) ...B; end, expiry and the
        # times Plaso does not place have no letter
        k = o[a]["kind"]
        if k in ("activity_started", "operation_activity_started"):
            return ".A.."
        return "...B" if k == "operation_created" else "...."
    if a == "windows_push_notifications":
        # Plaso: "Arrival Time", "Expiration Time" and "Modification Time"
        # have no letter, the handler's "Creation Time" is ...B
        return "...B" if o[a]["kind"] == "handler_created" else "...."
    if a == "webcache":
        # docs/webcache.md, by column: AccessedTime / LastAccessTime /
        # AccessTime "Last Access Time" .A..; CreationTime ...B; a container
        # entry's ModifiedTime "Content Modification Time" M...; the cookie's
        # LastModified is Plaso's "Modification Time" (no letter), as are
        # expiry, sync, post check, scavenge and last used times
        e = o[a]["event"]
        if e in ("AccessedTime", "LastAccessTime", "AccessTime"):
            return ".A.."
        if e == "CreationTime":
            return "...B"
        return "M..." if e == "ModifiedTime" else "...."
    if a in ("lnk", "jump_list"):
        b = o[a]
        if b["kind"] in ("tracker_created", "destlist_tracker_created"):
            return "...B"
        if b["kind"] == "destlist_entry":
            return "M..."
        link = b if a == "lnk" else b["link"]
        return link["macb"]
    return "...."


BROWSER_KIND_MACB_ARTIFACTS = {"chromium_history", "chromium_cookies", "chromium_autofill",
                               "chromium_extension_activity", "firefox_places", "firefox_cookies",
                               "firefox_downloads"}
BROWSER_KIND_MACB = {
    "page_visited": ".A..",                  # Last Visited Time
    "download_started": ".A..",              # Start Time
    "download_last_accessed": ".A..",        # Last Access Time
    "cookie_last_accessed": ".A..",          # Last Access Time
    "cookie_created": "...B",                # Creation Time
    "autofill_created": "...B",              # Creation Time
    "bookmark_added": "...B",                # Added Time
    "bookmark_annotation_added": "...B",     # Added Time
    "bookmark_modified": "M...",             # Content Modification Time
    "bookmark_annotation_modified": "M...",  # Content Modification Time
    "bookmark_removed": "M...",              # Content Deletion Time
}

REGISTRY_FIELD_MACB = {
    "key last-write time": "M...",
    "amcache file modification time": "M...",
    "shell item modification time": "M...",
    "amcache file creation time": "...B",
    "shell item creation time": "...B",
    "shell item access time": ".A..",
    # Plaso shows these descriptions with an A (plaso/output/mediator.py)
    "bam last execution time": ".A..",
    "userassist last execution time": ".A..",
    "device last arrival date": ".A..",
}


def expected_inode(o):
    a = o["source"]["artifact"]
    if a == "mft":
        return str(o["locator"]["mft_entry"])
    if a == "usn":
        e = o["usn"]["file_reference"].get("entry")
        return "-" if e is None else str(e)
    return "-"


def body_unescape_split(line):
    """Split on '|' and decode %XX in the name, as mactime does (one byte each)."""
    fields = line.split("|")
    name = fields[1].encode("utf-8")
    out, i = bytearray(), 0
    while i < len(name):
        if name[i:i + 1] == b"%":
            out.append(int(name[i + 1:i + 3], 16))
            i += 3
        else:
            out += name[i:i + 1]
            i += 1
    fields[1] = out.decode("utf-8")
    return fields


def digest_lines(path):
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for line in f:
            h.update(line)
            n += 1
    return h.hexdigest(), n


def locator_text(loc):
    # JSON true/false as WLP writes them
    return " ".join("%s=%s" % (k, str(v).lower() if isinstance(v, bool) else v)
                    for k, v in loc.items() if v is not None)


def check(out, require):
    m = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    exports = m.get("exports", {})
    problems = []
    summary = {}
    for fmt in require:
        if not any(e["format"] == fmt for e in exports.values()):
            problems.append("manifest lists no %s export" % fmt)
    files = {f["source_id"]: f for f in m["files"]}
    for name, ex in exports.items():
        path = os.path.join(out, name)
        sha, nlines = digest_lines(path)
        rec = m["outputs"].get(name)
        if not rec or rec["sha256"] != sha or rec["lines"] != nlines or ex["sha256"] != sha:
            problems.append("%s: SHA-256 or line count differs from the manifest" % name)
        is_l2t = ex["format"] == "l2tcsv"
        rows = collections.Counter()
        skipped = collections.Counter()
        skip_reasons = collections.Counter()
        bad = []
        with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8", newline="\n") as tl, \
                open(path, encoding="utf-8", newline="\n") as ef:
            if is_l2t:
                h = ef.readline().rstrip("\n")
                if h != L2T_HEADER:
                    bad.append("header is %r" % h)
            for n, raw in enumerate(tl, 1):
                if len(bad) > 20:
                    break
                o = json.loads(raw)
                sid, rel = o["source"]["source_id"], o["source"]["relative_path"]
                t = o["time"]
                valid = t["status"] == "valid" and t.get("filetime") is not None
                secs = floor_seconds(t["filetime"]) if valid else None
                if t["status"] == "local":
                    # a local time with no zone to convert it is in neither export
                    skipped[sid] += 1
                    skip_reasons["local_time_not_converted"] += 1
                    continue
                if not is_l2t and (secs is None or secs <= 0):
                    skipped[sid] += 1
                    skip_reasons["no_valid_time" if secs is None else
                                 "unix_second_zero" if secs == 0 else "before_1970"] += 1
                    continue
                line = ef.readline()
                if not line.endswith("\n"):
                    bad.append("ends early at timeline line %d" % n)
                    break
                line = line[:-1]
                where = "timeline line %d" % n
                if is_l2t:
                    f = line.split(",")
                    if len(f) != 17:
                        bad.append("%s: %d fields" % (where, len(f)))
                        continue
                    if valid:
                        d = UNIX + datetime.timedelta(seconds=secs)
                        exp = (d.strftime("%m/%d/") + "%04d" % d.year, d.strftime("%H:%M:%S"), "UTC")
                    else:
                        exp = ("00/00/0000", "'--:--:--", "-")
                    if tuple(f[0:3]) != exp:
                        bad.append("%s: date/time/timezone %s, expected %s" % (where, f[0:3], exp))
                    if f[3] != expected_macb(o):
                        bad.append("%s: MACB %s, expected %s" % (where, f[3], expected_macb(o)))
                    if f[11] != "2" or f[12] != sanitize(rel) or f[13] != expected_inode(o):
                        bad.append("%s: version/filename/inode %s" % (where, f[11:14]))
                    if valid == f[14].startswith("no valid time"):
                        bad.append("%s: notes %r do not match the time status" % (where, f[14]))
                    extra = f[16].split("; ")
                    want = ["source_id: " + sid, "relative_path: " + clean(rel),
                            "evidence_instance: " + clean(o["source"]["evidence_instance"]),
                            "artifact: " + o["source"]["artifact"],
                            "locator: " + locator_text(o["locator"])]
                    if extra[:5] != want:
                        bad.append("%s: extra starts %r" % (where, extra[:5]))
                    if valid and ("time_utc: " + t["value"]) not in extra:
                        bad.append("%s: extra lacks time_utc" % where)
                else:
                    try:
                        f = body_unescape_split(line)
                    except (ValueError, IndexError, UnicodeDecodeError) as e:
                        bad.append("%s: %s" % (where, e))
                        continue
                    if len(f) != 11:
                        bad.append("%s: %d fields" % (where, len(f)))
                        continue
                    macb = expected_macb(o)
                    if macb == "....":
                        macb = "M..."
                    # columns: atime mtime ctime crtime <- A M C B
                    exp = [secs if macb[1] == "A" else 0, secs if macb[0] == "M" else 0,
                           secs if macb[2] == "C" else 0, secs if macb[3] == "B" else 0]
                    if [int(x) for x in f[7:11]] != exp:
                        bad.append("%s: times %s, expected %s" % (where, f[7:11], exp))
                    if f[2] != (expected_inode(o) if expected_inode(o) != "-" else "0"):
                        bad.append("%s: inode %s" % (where, f[2]))
                    nm = f[1]
                    for part in ("relative_path=%s; " % caret(rel), "locator=%s; " % locator_text(o["locator"]),
                                 "time_utc=%s; " % t["value"]):
                        if part not in nm:
                            bad.append("%s: name lacks %r" % (where, part))
                    if not nm.endswith("; source_id=%s)" % sid):
                        bad.append("%s: name does not end with its source ID" % where)
                rows[sid] += 1
            if ef.readline():
                bad.append("more lines than timeline events")
        for sid, f in files.items():
            if rows[sid] + skipped[sid] != f["events"]:
                bad.append("%s: %d rows + %d skipped, manifest says %d events"
                           % (f["relative_path"], rows[sid], skipped[sid], f["events"]))
        if sum(rows.values()) != ex["rows"]:
            bad.append("%d rows, manifest says %d" % (sum(rows.values()), ex["rows"]))
        if not is_l2t:
            if dict(skip_reasons) != {k: v for k, v in ex["skipped"].items() if v}:
                bad.append("skipped %s, manifest says %s" % (dict(skip_reasons), ex["skipped"]))
            if {k: v for k, v in skipped.items()} != ex["skipped_by_source"]:
                bad.append("skipped_by_source differs")
        if ex.get("evidence_time_zone_applied") is not False:
            bad.append("evidence_time_zone_applied is not false")
        problems += ["%s: %s" % (name, b) for b in bad]
        summary[name] = {"rows": sum(rows.values()), "skipped": dict(skip_reasons),
                         "sources": len(rows)}
    return problems, summary


def main():
    out = sys.argv[1]
    require = []
    if len(sys.argv) > 3 and sys.argv[2] == "--require":
        require = sys.argv[3].split(",")
    problems, summary = check(out, require)
    print(json.dumps({"exports": summary, "problems": problems[:50], "ok": not problems}, indent=1))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
