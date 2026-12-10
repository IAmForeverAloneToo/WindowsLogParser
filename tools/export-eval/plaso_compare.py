"""Compare WLP's l2tcsv export with Plaso's own l2tcsv output for the same inputs
(test tooling only; Plaso is a reference, never run or linked by WLP).

usage: python -I tools/export-eval/plaso_compare.py <wlp timeline.l2t.csv> <plaso l2tcsv> <input-root>
           [--map PLASO_FILENAME=RELATIVE_PATH ...] [--expect expected.json --name NAME]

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
    return cat, examples


def main():
    wlp_path, plaso_path, root = sys.argv[1:4]
    for i, a in enumerate(sys.argv):
        if a == "--map":
            k, _, v = sys.argv[i + 1].partition("=")
            MAP[k] = v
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
