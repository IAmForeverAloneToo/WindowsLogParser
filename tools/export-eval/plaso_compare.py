"""Compare WLP's l2tcsv export with Plaso's own l2tcsv output for the same inputs
(test tooling only; Plaso is a reference, never run or linked by WLP).

usage: python -I tools/export-eval/plaso_compare.py <wlp timeline.l2t.csv> <plaso l2tcsv> <input-root>
           [--map PLASO_FILENAME=RELATIVE_PATH ...] [--skip RELATIVE_PREFIX ...]
           [--expect expected.json --name NAME]

Plaso's `filename` column is "OS:<absolute path>"; <input-root> is the
absolute input directory WLP was given, so both sides name a file by the
same relative path (--map names a file Plaso read inside an image, such as
"NTFS:\\$Extend\\$UsnJrnl:$J", by the relative path of WLP's extracted copy).
Rows are joined per artifact:

  evtx      (file, record number): Plaso's "Creation Time" row against WLP's
            row (date, time, timezone, MACB, source, sourcetype, host, event
            identifier); Plaso's separate written-time row ("M...") against
            WLP's written_time attribute, truncated to the second
  mft       (file, file reference, attribute, date, time, MACB) as multisets
  usn       (file, USN): date, time, timezone, MACB, type, source, sourcetype,
            file reference and name
  registry  (file, date, time, key path): WLP's key path must end Plaso's
            (Plaso prefixes the hive's mount point, e.g. HKEY_LOCAL_MACHINE\\System).
            WLP's value-parser rows are matched first, against Plaso plugin
            rows only, also on the time meaning (the type column), and then
            MACB, source and sourcetype are compared; key rows are matched
            against whatever is left
  pca, setupapi, firewall_log, powershell_transcript, defender_detection
            (file, type, MACB, date, time, timezone, identity) as multisets,
            where identity is the executable (PCA), the short message
            (SetupAPI, firewall), the user (transcripts) and the SHA-256
            (Defender); Plaso's Defender "Recorded Time" row is compared with
            WLP's tracking-start row of the last resource that has one
  browser   (WEBHIST rows, which include WebCache, and the Windows Timeline
            and Windows Push Notification Database rows) as sets of (file,
            sourcetype, type, date, time):
            psort groups a record's same-second times into one row and drops
            repeated events, so a Plaso row adds one key per type; Plaso's
            rows for "<db>-wal" (its pass with the WAL applied) count under
            <db>, where WLP writes both views; the MACB letters of
            single-type rows are compared per (sourcetype, type). Being a
            set comparison at whole seconds, it cannot see a row whose key
            another row of the same file already supplies: the exact,
            event-by-event comparison is tools/browser-eval/plaso_browser.py
  prefetch, lnk, jump_list, recycle_bin
            (file, sourcetype, the set of types, MACB, date, time, identity),
            where identity is what names the row in both tools' short text:
            the executable (Prefetch runs), the device path (volumes), the
            UUID (tracker times), the shell item's name, the DestList entry
            number, the deleted file's original path and a link's local
            (else network) path.

Every row on either side ends up in exactly one named category. With
--expect, the counts must equal the recorded ones for NAME, and every
category must be explained there; otherwise the run fails.
"""
import collections
import json
import re
import sys

REC = re.compile(r"Record Number: (\d+)")
FREF = re.compile(r"File reference: (\d+-\d+)")
ATTR = re.compile(r"Attribute name: (\$[A-Z_]+)")
LOC_REC = re.compile(r"record_number=(\d+)")
# Plaso plugins that put every value of a key in one event (one l2tcsv row)
ONE_ROW_PER_KEY = {"winreg/windows_run", "winreg/winlogon", "winreg/windows_boot_execute"}


def rows(path):
    with open(path, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        header = f.readline().rstrip("\n").split(",")
        assert header[0] == "date" and len(header) == 17, header
        for line in f:
            r = line.rstrip("\n").split(",")
            if len(r) != 17:
                # Plaso's own output: a field that held a comma it did not
                # replace would show here; count it rather than guess.
                yield None
                continue
            yield dict(zip(header, r))


def extra_items(r):
    out = {}
    for item in r["extra"].split("; "):
        k, _, v = item.partition(": ")
        out.setdefault(k, v)
    return out


MAP = {}
# --skip PREFIX: leave out WLP's rows for files under PREFIX (a file that is in
# the input only to give the time zone, compared elsewhere).
SKIP = []


def rel_of(plaso_filename, root):
    if plaso_filename in MAP:
        return MAP[plaso_filename]
    p = plaso_filename
    if p.startswith("OS:"):
        p = p[3:]
    root = root.rstrip("/") + "/"
    return p[len(root):] if p.startswith(root) else None


def compare(wlp_path, plaso_path, root):
    cat = collections.Counter()
    examples = collections.defaultdict(list)

    def note(c, ex=None):
        cat[c] += 1
        if ex is not None and len(examples[c]) < 3:
            examples[c].append(ex)

    wlp = collections.defaultdict(list)
    for r in rows(wlp_path):
        if r is None:
            note("wlp_row_not_17_fields")
            continue
        if any(r["filename"].startswith(p) for p in SKIP):
            continue
        wlp[r["format"]].append(r)
    plaso = collections.defaultdict(list)
    for r in rows(plaso_path):
        if r is None:
            note("plaso_row_not_17_fields")
            continue
        plaso[r["format"].split("/")[0]].append(r)

    # ---------------- EVTX ----------------
    if wlp.get("wlp/evtx") or plaso.get("winevtx"):
        w = {}
        for r in wlp.get("wlp/evtx", []):
            x = extra_items(r)
            w[(r["filename"], LOC_REC.search(x["locator"]).group(1))] = (r, x)
        p_created, p_written = {}, {}
        for r in plaso.get("winevtx", []):
            m = REC.search(r["desc"])
            k = (rel_of(r["filename"], root), m.group(1) if m else None)
            if "Creation Time" in r["type"]:
                p_created[k] = r
            if "Content Modification Time" in r["type"]:
                p_written[k] = r
        for k, (r, x) in w.items():
            p = p_created.get(k)
            if p is None:
                note("evtx_only_in_wlp" + ":" + str(k[0]), k)
                continue
            fields = [f for f in ("date", "time", "timezone", "source", "sourcetype", "host")
                      if r[f] != p[f]]
            if r["short"].split("]")[0] != p["short"].split("]")[0]:
                fields.append("event_identifier")
            if r["MACB"] != p["MACB"]:
                fields.append("MACB")
            if not fields:
                note("evtx_created_row_equal")
            else:
                note("evtx_created_row_differs:" + "+".join(fields), [k, {f: (r.get(f), p.get(f)) for f in fields if f in r}])
            q = p_written.get(k)
            wt = x.get("written_time", "")
            if q is not None and q is not p:
                # Plaso's separate written-time row against WLP's attribute
                if re.match(r"\d{4}-\d\d-\d\dT", wt):
                    d = "%s/%s/%s" % (wt[5:7], wt[8:10], wt[0:4])
                    if (d, wt[11:19]) == (q["date"], q["time"]):
                        note("evtx_written_row_equals_wlp_written_time")
                    else:
                        note("evtx_written_row_differs", [k, wt, q["date"], q["time"]])
                else:
                    note("evtx_written_row_but_wlp_written_time_" + wt.split(" ")[0], [k, wt, q["date"], q["time"]])
        for k in p_created:
            if k not in w:
                note("evtx_only_in_plaso" + ":" + str(k[0]), k)

    # ---------------- $MFT ----------------
    if wlp.get("wlp/mft") or plaso.get("mft"):
        def key(r, rel):
            fr, at = FREF.search(r["desc"]), ATTR.search(r["desc"])
            return (rel, fr.group(1) if fr else None, at.group(1) if at else None,
                    r["date"], r["time"], r["MACB"])
        a = collections.Counter(key(r, r["filename"]) for r in wlp.get("wlp/mft", []))
        b = collections.Counter()
        for r in plaso.get("mft", []):
            if r["sourcetype"] != "NTFS file stat":
                # e.g. the time in an $OBJECT_ID's version 1 UUID (sourcetype
                # "System"): WLP does not decode $OBJECT_ID
                note("mft_only_in_plaso_not_file_stat:%s:%s" % (r["sourcetype"], rel_of(r["filename"], root) or r["filename"]))
                continue
            b[key(r, rel_of(r["filename"], root) or r["filename"])] += 1
        both = a & b
        cat["mft_rows_equal"] += sum(both.values())
        only_w, only_p = a - b, b - a
        # Plaso shows a zero FILETIME as 1601-01-01; WLP calls it invalid
        z = collections.Counter()
        for k, n in only_p.items():
            if k[3:5] == ("01/01/1601", "00:00:00"):
                z[(k[0], k[1], k[2], k[5])] += n
        for k, n in list(only_w.items()):
            if k[3] == "00/00/0000":
                m = min(n, z[(k[0], k[1], k[2], k[5])])
                if m:
                    cat["mft_zero_filetime_wlp_invalid_plaso_1601"] += m
                    z[(k[0], k[1], k[2], k[5])] -= m
                    only_w[k] -= m
                    only_p[(k[0], k[1], k[2], "01/01/1601", "00:00:00", k[5])] -= m
        for k, n in (+only_w).items():
            for _ in range(n):
                note("mft_only_in_wlp:" + str(k[0]), list(k))
        for k, n in (+only_p).items():
            for _ in range(n):
                note("mft_only_in_plaso:" + str(k[0]), list(k))

    # ---------------- USN ----------------
    if wlp.get("wlp/usn") or plaso.get("usnjrnl"):
        w = {}
        for r in wlp.get("wlp/usn", []):
            w[(r["filename"], extra_items(r).get("usn"))] = r
        p = {}
        for r in plaso.get("usnjrnl", []):
            p[(rel_of(r["filename"], root), extra_items(r).get("update_sequence_number"))] = r
        for k, r in w.items():
            q = p.get(k)
            if q is None:
                note("usn_only_in_wlp" + ":" + str(k[0]), k)
                continue
            fields = [f for f in ("date", "time", "timezone", "MACB", "type", "source", "sourcetype")
                      if r[f] != q[f]]
            wr = r["short"].split(" ")
            # short: "<name> <entry-seq> <reasons>" on both sides
            if FREF.search(q["desc"]).group(1) != FREF.search(r["desc"]).group(1):
                fields.append("file_reference")
            if not q["desc"].startswith(extra_items(r).get("file_name", "\0") + " "):
                fields.append("name")
            note("usn_row_equal" if not fields else "usn_row_differs:" + "+".join(fields),
                 None if not fields else [k, {f: (r.get(f), q.get(f)) for f in fields if f in r}])
        for k in p:
            if k not in w:
                note("usn_only_in_plaso" + ":" + str(k[0]), k)

    # ---------------- registry ----------------
    if wlp.get("wlp/registry_hive") or plaso.get("winreg"):
        idx = collections.defaultdict(list)
        for r in plaso.get("winreg", []):
            # "[key path] (empty)" or "[key path] name: [REG_TYPE] data ...";
            # a key name may itself hold "]"
            m = (re.match(r"\[(.*?)\] (?=[^\[\]]*?: \[[A-Z_0-9]+\])", r["desc"])
                 or re.match(r"\[(.*)\] \(empty\)$", r["desc"])
                 or re.match(r"\[(.*?)\]", r["desc"]))
            # [key path or None, row, used, time meanings not yet matched]:
            # Plaso merges events of one item at the same second into one row
            # whose type lists every meaning ("Creation Time; Last Access Time")
            idx[(rel_of(r["filename"], root), r["date"], r["time"])].append(
                [m.group(1) if m else None, r, False, set(r["type"].split("; ")), set()])
        # Plaso's row order within one second differs between runs (its
        # workers run in parallel), so put each second's rows in a fixed
        # order before matching: the default plugin's key rows first (they
        # are the keys' own last-write times), then by plugin and text.
        for lst in idx.values():
            lst.sort(key=lambda c: (c[1]["format"] != "winreg/winreg_default", c[1]["format"], c[0] or "", c[1]["desc"]))
        plugin_keys = collections.defaultdict(set)
        for (rel, _d, _t), lst in idx.items():
            for path, r, _u, _t, _k in lst:
                if r["format"] != "winreg/winreg_default" and path is not None:
                    plugin_keys[rel].add(path)
        key_rows = []
        for r in wlp.get("wlp/registry_hive", []):
            x = extra_items(r)
            event_type = x.get("event_type", "key_last_write")
            if event_type == "key_last_write":
                key_rows.append((r, x))
                continue
            # a value-parser row (ShimCache, UserAssist, services and so on):
            # matched first, and only against a Plaso plugin row of the same
            # file, second, key and time meaning; plaso_artifacts.py compares
            # these events field by field from timeline.jsonl
            m = re.search(r"; key_path: (.*?); path_status: ", r["extra"])
            kp = m.group(1) if m else x.get("key_path", "")
            here = [c for c in idx.get((r["filename"], r["date"], r["time"]), [])
                    if c[1]["format"] != "winreg/winreg_default" and r["type"] in c[1]["type"].split("; ")]
            keyed = [c for c in here if c[0] is not None and (c[0].endswith("\\" + kp) if kp else True)]
            cands = [c for c in keyed if r["type"] in c[3]]
            how = ""
            if not cands:
                # Plaso's run, winlogon and boot_execute plugins put every
                # value of a key in one event, so one Plaso row stands for
                # several WLP rows of the same key
                cands = [c for c in keyed if kp in c[4] and c[1]["format"] in ONE_ROW_PER_KEY]
                how = "_one_plaso_row_per_key"
            if not cands:
                # some Plaso plugins (bam, shell items) print no key path
                cands = [c for c in here if c[0] is None and r["type"] in c[3]]
                how = "_no_key_path_in_plaso"
            found = min(cands, key=lambda c: (c[0].count("\\"), len(c[0])) if c[0] else (0, 0)) if cands else None
            if found is None:
                image = re.search(r"image=(\w+)", x["locator"]).group(1)
                note("registry_value_row_only_in_wlp%s%s:%s:%s" % ("" if image == "primary" else "_" + image,
                                                                  "_no_time" if r["type"] == "Not a time" else "",
                                                                  event_type, r["filename"]),
                     [r["filename"], kp, r["date"], r["time"], r["type"]])
                continue
            found[2] = True
            found[3].discard(r["type"])
            found[4].add(kp)
            # Plaso's MACB and type columns describe the whole merged row
            diffs = [f for f in ("source", "sourcetype") if found[1][f] != r[f]]
            if found[1]["type"] == r["type"] and found[1]["MACB"] != r["MACB"]:
                diffs.append("MACB")
            note(("registry_value_row_equal%s:%s" % (how, event_type)) if not diffs
                 else "registry_value_row_differs:%s:%s" % (event_type, "+".join(diffs)),
                 None if not diffs else [r["filename"], kp, {f: (r[f], found[1][f]) for f in diffs}])
        for r, x in key_rows:
            # a key name may hold "; ", so take the key path between its
            # neighbours in WLP's fixed attribute order
            m = re.search(r"; key_path: (.*?); key_name: ", r["extra"])
            kp = m.group(1) if m else x.get("key_path", "")
            image = re.search(r"image=(\w+)", x["locator"]).group(1)
            # of the candidates at the same second, the one with the shortest
            # path ending in WLP's key path (Plaso adds only a mount point)
            cands = [c for c in idx.get((r["filename"], r["date"], r["time"]), [])
                     if not c[2] and c[0] is not None and (c[0].endswith("\\" + kp) if kp else c[0].count("\\") <= 1)]
            found = min(cands, key=lambda c: (c[0].count("\\"), len(c[0]))) if cands else None
            if found:
                found[2] = True
                note("registry_key_equal" + ("" if image == "primary" else "_" + image))
            elif kp and any(p.endswith("\\" + kp) or ("\\" + kp + "\\") in p
                            for p in plugin_keys.get(r["filename"], ())):
                # Plaso parsed this key with a plugin, which writes the times
                # it finds in the values, not the key's last-write time
                note("registry_only_in_wlp_key_parsed_by_plaso_plugin:" + r["filename"],
                     [r["filename"], kp, r["date"], r["time"]])
            else:
                note("registry_only_in_wlp_" + image + ":" + r["filename"], [r["filename"], kp, r["date"], r["time"]])
        for lst in idx.values():
            for path, r, used, _t, _k in lst:
                if not used:
                    note("registry_only_in_plaso%s:%s:%s:%s" % ("" if path is not None else "_no_key_path",
                                                             r["format"], r["type"], rel_of(r["filename"], root)),
                         [r["filename"], path, r["date"], r["time"]])
    # ---------------- Prefetch, LNK, jump lists, Recycle Bin ----------------
    SHELL_WLP = ("wlp/prefetch", "wlp/lnk", "wlp/jump_list", "wlp/recycle_bin")
    SHELL_PLASO = ("prefetch", "lnk", "olecf", "custom_destinations", "recycle_bin", "recycle_bin_info2")
    if any(wlp.get(f) for f in SHELL_WLP) or any(plaso.get(f) for f in SHELL_PLASO):
        def ident(r):
            st, short = r["sourcetype"], r["short"]
            if st == "WinPrefetch":
                return short.split(" was run ")[0]
            if st == "System":
                return short.split(" ")[0].lower().strip("{}")
            if st == "File entry shell item":
                m = re.match(r"Name: (.*?)(?: NTFS file reference: | Origin: |$)", short)
                return m.group(1) if m else short
            if st == "OLECF Dest list entry":
                m = re.match(r"Entry: (\d+)", short)
                return m.group(1) if m else short
            if st == "Windows Shortcut":
                # the local or network path, from the full description
                labels = ("Network path|cmd arguments|env location|Relative path|Working dir"
                          "|Icon location|Link target")
                m = re.search(r"(?:Local|Network) path: (.*?)(?: (?:%s): |$)" % labels, r["desc"])
                # Plaso's LNK message doubles every backslash of a path
                path = m.group(1) if m else ""
                return path if r["format"].startswith("wlp/") else path.replace("\\\\", "\\")
            if st == "Recycle Bin":
                return short[len("Deleted file: "):] if short.startswith("Deleted file: ") else short
            return ""

        def key(r, rel):
            # psort groups events of identical data and time into one row
            # ("Creation Time; Creation Time; Last Access Time"), so a row is
            # keyed by the set of its descriptions
            types = "; ".join(sorted(set(r["type"].split("; "))))
            return (rel, r["sourcetype"], types, r["MACB"], r["date"], r["time"], ident(r))
        a = collections.Counter(key(r, r["filename"]) for f in SHELL_WLP for r in wlp.get(f, []))
        b = collections.Counter()
        for f in SHELL_PLASO:
            for r in plaso.get(f, []):
                rel = rel_of(r["filename"], root) or r["filename"]
                if r["sourcetype"] == "OLECF Item":
                    # the compound file's own directory entry times (olecf_default)
                    note("shell_only_in_plaso_olecf_item:" + rel, [rel, r["date"], r["time"]])
                    continue
                b[key(r, rel)] += 1
        # Plaso writes a name holding an unpaired UTF-16 surrogate with a
        # Python escape ("\\U0000d800"); WLP writes U+FFFD
        SURR = re.compile(r"\\U0000d[89a-f][0-9a-f]{2}")
        def surr(k):
            return k[:6] + (SURR.sub("\ufffd", k[6]),)
        b_surr = {surr(k): k for k in b if SURR.search(k[6])}
        # psort merges events of identical data and time into one row, also
        # across the links of one jump list that point at the same folder
        b_loose = collections.defaultdict(list)
        for k in b:
            b_loose[(k[0], k[1], k[4], k[5], k[6])].append(k)
        used_surr = set()
        for k in set(a) | set(b):
            if k in a and k in b:
                cat["shell_rows_equal:" + k[1]] += 1
            elif k in a and k in b_surr:
                note("shell_rows_equal_but_unpaired_surrogate:%s:%s" % (k[1], k[0]), list(k))
                used_surr.add(b_surr[k])
            elif k in a and any(set(k[2].split("; ")) < set(q[2].split("; ")) and q in a
                                for q in b_loose.get((k[0], k[1], k[4], k[5], k[6]), [])):
                note("shell_wlp_row_merged_by_psort:%s:%s" % (k[1], k[0]), list(k))
            elif k in a:
                note("shell_only_in_wlp:%s:%s" % (k[1], k[0]), list(k))
            elif k not in used_surr and not (k in b_surr.values() and surr(k) in a):
                note("shell_only_in_plaso:%s:%s" % (k[1], k[0]), list(k))
            # psort drops an event identical to one already written (the same
            # link stored twice in one jump list); WLP writes each
            if a.get(k, 0) > 1:
                cat["shell_wlp_repeated_row:%s:%s" % (k[1], k[0])] += a[k] - 1
            if b.get(k, 0) > 1:
                cat["shell_plaso_repeated_row:%s:%s" % (k[1], k[0])] += b[k] - 1
    # ---------- PCA, SetupAPI, firewall log, transcripts, Defender ----------
    LOGS = {
        "Program Compatibility Assistant (PCA) Log": "pca",
        "Setup API Log": "setupapi",
        "Windows Firewall Log": "firewall_log",
        "PowerShell Transcript Event": "powershell_transcript",
        "Windows Defender Detection History Log": "defender_detection",
    }
    p_logs = [r for f in plaso.values() for r in f if r["sourcetype"] in LOGS]
    w_logs = [r for a in LOGS.values() for r in wlp.get("wlp/" + a, [])]
    if p_logs or w_logs:
        def lident(r, wlp_side):
            st = r["sourcetype"]
            if st.startswith("Program Compatibility"):
                m = re.match(r"\[(.*)\] was executed", r["desc"])
                return m.group(1) if m else r["desc"]
            if st in ("Setup API Log", "Windows Firewall Log"):
                return r["short"]
            if st.startswith("PowerShell"):
                return r["user"]
            if st.startswith("Windows Defender"):
                if wlp_side:
                    return extra_items(r).get("resource.tracking.ThreatTrackingSha256", "-")
                m = re.search(r" Hash: ([0-9a-f]{64})", r["desc"])
                return m.group(1) if m else "-"
            return ""

        def lkey(r, rel, wlp_side):
            return (rel, LOGS[r["sourcetype"]], r["type"], r["MACB"], r["date"], r["time"],
                    r["timezone"], lident(r, wlp_side))
        a = collections.Counter()
        wlp_extra = collections.Counter()
        last_tracking = {}
        for r in w_logs:
            if r["type"] == "Boot Session Time":
                note("logs_only_in_wlp_setupapi_boot_session:" + r["filename"])
                continue
            if r["type"] == "End Time" and LOGS[r["sourcetype"]] == "powershell_transcript":
                note("logs_only_in_wlp_transcript_end:" + r["filename"])
                continue
            if LOGS[r["sourcetype"]] == "defender_detection":
                if r["type"] != "Recorded Time":
                    note("logs_only_in_wlp_defender_%s:%s" % (r["type"].replace(" ", "_").lower(), r["filename"]))
                    continue
                x = extra_items(r)
                res = int(x.get("resource", "-1"))
                if res >= last_tracking.get(r["filename"], (-1, None))[0]:
                    if r["filename"] in last_tracking:
                        note("logs_only_in_wlp_defender_earlier_resource_tracking:" + r["filename"])
                    last_tracking[r["filename"]] = (res, r)
                else:
                    note("logs_only_in_wlp_defender_earlier_resource_tracking:" + r["filename"])
                continue
            a[lkey(r, r["filename"], True)] += 1
        for _res, r in last_tracking.values():
            a[lkey(r, r["filename"], True)] += 1
        b = collections.Counter()
        for r in p_logs:
            b[lkey(r, rel_of(r["filename"], root) or r["filename"], False)] += 1
        both = a & b
        for k, n in both.items():
            cat["logs_rows_equal:" + k[1]] += n
        plaso_files = {k[0] for k in b}
        for k, n in (a - b).items():
            for _ in range(n):
                if k[0] not in plaso_files:
                    # Plaso wrote no row at all for this file
                    note("logs_only_in_wlp_file_plaso_read_nothing:%s:%s" % (k[1], k[0]), list(k))
                elif k[1] == "powershell_transcript":
                    note("logs_only_in_wlp_transcript_start:%s" % k[0], list(k))
                else:
                    note("logs_only_in_wlp:%s:%s" % (k[1], k[0]), list(k))
        for k, n in (b - a).items():
            for _ in range(n):
                note("logs_only_in_plaso:%s:%s" % (k[1], k[0]), list(k))
    # ---------- browser databases (WEBHIST) ----------
    # (Windows Timeline and push notification rows are SQLite records too,
    # read with the same two passes, and are compared the same way)
    web_sources = ("WEBHIST", "Windows Timeline", "Windows Push Notification Database")
    w_web = [r for f, rs in wlp.items() for r in rs if r["source"] in web_sources]
    p_web = [r for rs in plaso.values() for r in rs if r["source"] in web_sources]
    if w_web or p_web:
        # psort writes one row for an event's times that fall in the same
        # second ("Creation Time; Last Access Time") and drops repeated
        # events; WLP writes a row per time. So both sides are compared as
        # sets of (file, sourcetype, time meaning, date, time), and the MACB
        # letters of every single-meaning Plaso row are checked against
        # WLP's for the same meaning.
        def st(x):
            # Plaso names its Firefox cookie rows "Firefox Cache"
            return "Firefox Cookies" if x == "Firefox Cache" else x
        a, b = collections.Counter(), set()
        macb_w, macb_p = {}, {}
        w_files = {r["filename"] for r in w_web}
        for r in w_web:
            k = (r["filename"], r["sourcetype"], r["type"], r["date"], r["time"])
            a[k] += 1
            macb_w.setdefault((r["sourcetype"], r["type"]), set()).add(r["MACB"])
        for r in p_web:
            rel = rel_of(r["filename"], root) or r["filename"]
            # Plaso reads a database alone and again with its -wal applied,
            # naming the second pass after the -wal file; WLP writes both
            # views under the database's own path.
            for suf in ("-wal", "-journal"):
                if rel.endswith(suf) and rel[: -len(suf)] in w_files:
                    rel = rel[: -len(suf)]
            if r["sourcetype"] == "Google Analytics Cookies":
                note("webhist_only_in_plaso_google_analytics:" + rel)
                continue
            types = r["type"].split("; ")
            for t in types:
                b.add((rel, st(r["sourcetype"]), t, r["date"], r["time"]))
            if len(types) == 1:
                macb_p.setdefault((st(r["sourcetype"]), types[0]), set()).add(r["MACB"])
        for k, n in a.items():
            if k in b:
                cat["webhist_rows_equal:" + k[1]] += n
            else:
                for _ in range(n):
                    note("webhist_only_in_wlp:%s:%s:%s" % (k[1], k[2], k[0]), list(k))
        for k in b - set(a):
            note("webhist_only_in_plaso:%s:%s:%s" % (k[1], k[2], k[0]), list(k))
        for k in sorted(set(macb_w) & set(macb_p)):
            if macb_w[k] == macb_p[k]:
                cat["webhist_macb_equal:%s:%s" % k] += 1
            else:
                note("webhist_macb_differs:%s:%s" % k, {"wlp": sorted(macb_w[k]), "plaso": sorted(macb_p[k])})
    return cat, examples


def main():
    wlp_path, plaso_path, root = sys.argv[1:4]
    for i, a in enumerate(sys.argv):
        if a == "--map":
            k, _, v = sys.argv[i + 1].partition("=")
            MAP[k] = v
        if a == "--skip":
            SKIP.append(sys.argv[i + 1])
    cat, examples = compare(wlp_path, plaso_path, root)
    res = {"categories": dict(sorted(cat.items())), "examples": dict(examples)}
    rc = 0
    if "--expect" in sys.argv:
        exp = json.load(open(sys.argv[sys.argv.index("--expect") + 1], encoding="utf-8"))
        want = exp[sys.argv[sys.argv.index("--name") + 1]]["categories"]
        expl = exp["explanations"]
        got = {k: v for k, v in cat.items() if v}
        res["unexplained"] = sorted(k.split(":")[0] for k in got if k.split(":")[0] not in expl)
        res["count_differences"] = {k: [got.get(k, 0), want.get(k, 0)]
                                    for k in set(got) | set(want) if got.get(k, 0) != want.get(k, 0)}
        rc = 1 if res["unexplained"] or res["count_differences"] else 0
    print(json.dumps(res, indent=1, default=str))
    return rc


if __name__ == "__main__":
    sys.exit(main())
