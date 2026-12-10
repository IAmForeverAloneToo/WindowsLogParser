"""Compare WLP's Prefetch, LNK, jump list and Recycle Bin events with Eric
Zimmerman's PECmd, LECmd, JLECmd and RBCmd (test tooling only: the tools are
a reference, never run or linked by WLP).

usage:
  python -I tools/shell-eval/ez_compare.py stage <sample tree> <wlp out> <stage dir>
  python -I tools/shell-eval/ez_compare.py compare <wlp out> <stage dir> <csv dir>
        [--expect expected.json] [--observed observed.json]

`stage` copies every file of the tree that WLP decoded as one of the four
artifacts, or whose name either tool set selects on (.pf, .lnk,
*Destinations-ms, $I*, INFO2*), to <stage>/<tool>/<n>/<name>, adding the
extension the tool selects on when the name lacks it (the EZ tools pick files
by name, many public samples are not named that way, and an automatic or
custom jump list's type is in its extension). <stage>/map.json records which
sample file each <tool>/<n> is.

The tools then run once per staged folder, in CI:
  PECmd -d <stage>/pecmd --csv <csv>/pecmd  --dt "yyyy-MM-dd HH:mm:ss.fffffff"
  LECmd -d <stage>/lecmd --csv <csv>/lecmd  (same --dt)
  JLECmd -d <stage>/jlecmd --csv <csv>/jlecmd (same --dt)
  RBCmd -d <stage>/rbcmd --csv <csv>/rbcmd  (same --dt)

`compare` joins each CSV row to the sample file it came from and compares,
per file:

  pecmd   executable name, hash, run count, the run times in file order
          (LastRun, PreviousRun0..6) and the first two volumes' creation times
  lecmd   the three header target times, the tracker time (from the file
          droid, as LECmd computes it), machine ID, MAC address, target size,
          local path (base path plus common path suffix), relative path,
          working directory, arguments, name (description) and icon location
  jlecmd  automatic: per DestList entry number, its last-used time, its
          tracker time, host name and pin status, and the target times of the
          entry's link stream; custom: the multiset of (target times, size,
          local path) over the file's links
  rbcmd   the multiset of (original path, size, deletion time)

Every compared field of every file lands in exactly one category,
"<tool>:<field>:equal" or "<tool>:<field>:<reason>". With --expect the
category counts must equal the recorded ones and every category that is not
":equal" must carry an explanation; otherwise the run fails (exit 1).
"""
import collections
import csv
import glob
import json
import os
import re
import shutil
import sys

# LECmd and JLECmd put whole property stores and extra blocks in one cell.
csv.field_size_limit(2**31 - 1)

TOOLS = ("pecmd", "lecmd", "jlecmd", "rbcmd")
ART_TOOL = {"prefetch": "pecmd", "lnk": "lecmd", "jump_list": "jlecmd", "recycle_bin": "rbcmd"}


def by_name(name):
    n = name.lower()
    if n.endswith(".pf"):
        return "pecmd"
    if n.endswith(".lnk"):
        return "lecmd"
    if n.endswith("automaticdestinations-ms") or n.endswith("customdestinations-ms"):
        return "jlecmd"
    if n.startswith("$i") or n.startswith("info2"):
        return "rbcmd"
    return None


def staged_name(tool, name, fmt):
    n = name.lower()
    if tool == "pecmd" and not n.endswith(".pf"):
        return name + ".pf"
    if tool == "lecmd" and not n.endswith(".lnk"):
        return name + ".lnk"
    if tool == "jlecmd":
        auto = n.endswith("automaticdestinations-ms") or (fmt or "").startswith("automatic")
        custom = n.endswith("customdestinations-ms") or (fmt or "").startswith("custom")
        if n.endswith("automaticdestinations-ms") or n.endswith("customdestinations-ms"):
            return name
        if auto:
            return name + ".automaticDestinations-ms"
        if custom:
            return name + ".customDestinations-ms"
        return name + ".customDestinations-ms"
    # RBCmd's directory mode takes only files named $I* or exactly INFO2.
    if tool == "rbcmd" and not name.startswith("$I"):
        return "INFO2"
    return name


def stage(tree, out, dest):
    manifest = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    if os.path.exists(dest):
        sys.exit(f"{dest} exists; stage into a new directory")
    mapping = {t: {} for t in TOOLS}
    for f in sorted(manifest["files"], key=lambda f: f["relative_path"]):
        rel = f["relative_path"]
        name = rel.rsplit("/", 1)[-1]
        tool = ART_TOOL.get(f.get("artifact")) or by_name(name)
        if tool is None:
            continue
        n = str(len(mapping[tool]))
        fmt = (f.get("details") or {}).get("format")
        d = os.path.join(dest, tool, n)
        os.makedirs(d)
        shutil.copyfile(os.path.join(tree, *rel.split("/")), os.path.join(d, staged_name(tool, name, fmt)))
        mapping[tool][n] = {"relative_path": rel, "artifact": f.get("artifact"), "disposition": f.get("disposition")}
    with open(os.path.join(dest, "map.json"), "w", encoding="utf-8") as fh:
        json.dump(mapping, fh, indent=1, sort_keys=True)
    print(json.dumps({t: len(m) for t, m in mapping.items()}))


# ---------------------------------------------------------------- compare

STAGED = re.compile(r"[\\/](pecmd|lecmd|jlecmd|rbcmd)[\\/](\d+)[\\/]")


def staged_key(path):
    m = STAGED.search(path or "")
    return (m.group(1), m.group(2)) if m else None


def ez_time(v):
    """'2001-02-21 16:33:49.2300000' (or ...+00:00) as WLP writes it."""
    v = (v or "").strip()
    if not v:
        return None
    m = re.fullmatch(r"(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?( ?[+-]\d\d:\d\d)?", v)
    if not m:
        return "unparsed:" + v
    if m.group(4) and m.group(4).strip() not in ("+00:00", "-00:00"):
        return "offset:" + v
    return f"{m.group(1)}T{m.group(2)}.{(m.group(3) or '').ljust(7, '0')}Z"


def wlp_time(v):
    # A link's target_times attribute writes an unset time as "0 (FILETIME is
    # zero (unset))"; the EZ tools leave the column empty.
    if v is None or v.startswith("0 ("):
        return None
    return v if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z", v) else "invalid:" + v


def s(v):
    return "" if v is None else str(v)


def ez_local_path(r):
    # LinkInfo: LocalBasePath then CommonPathSuffix ([MS-SHLLINK] 2.3). The
    # suffix also follows a network share, so it belongs to the local path
    # only when there is one.
    return s(r.get("LocalPath")) + s(r.get("CommonPath")) if s(r.get("LocalPath")) else ""


def ez_network_path(r):
    # LECmd's NetworkPath is the share name alone; WLP writes the share, a
    # separator and the common path suffix.
    net, common = s(r.get("NetworkPath")), s(r.get("CommonPath"))
    if not net:
        return ""
    return net + "\\" + common if common else net


def read_csvs(path, suffix=None):
    rows = []
    for f in sorted(glob.glob(os.path.join(path, "*.csv"))):
        if suffix is not None and not f.endswith(suffix):
            continue
        if suffix is None and f.endswith("_Timeline.csv"):
            continue
        with open(f, encoding="utf-8-sig", newline="") as fh:
            rows.extend(csv.DictReader(fh))
    return rows


def wlp_events(out):
    ev = collections.defaultdict(list)
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            e = json.loads(line)
            ev[e["source"]["relative_path"]].append(e)
    return ev


class Tally:
    def __init__(self):
        self.counts = collections.Counter()
        self.examples = collections.defaultdict(list)

    def add(self, cat, example=None):
        self.counts[cat] += 1
        if example is not None and len(self.examples[cat]) < 5:
            self.examples[cat].append(example)

    def field(self, tool, fld, ez, wlp, rel, reason=None):
        if ez == wlp:
            # Count agreement on an empty or unset value apart, so a field
            # that neither side ever fills can't pass as a match.
            self.add(f"{tool}:{fld}:equal" if ez not in (None, "", [], ()) else f"{tool}:{fld}:both_empty")
        else:
            self.add(f"{tool}:{fld}:{reason or 'differs'}", {"file": rel, "ez": ez, "wlp": wlp})


def first(evs, key):
    for e in evs:
        if key in e:
            return e[key]
    return None


def tracker_time(evs, art, kind):
    for e in evs:
        b = e.get(art) or {}
        if b.get("kind") == kind and "droid_file" in (b.get("uuid_roles") or []):
            return wlp_time(e["time"].get("value"))
    return None


def compare_pecmd(t, rows, files, ev):
    seen = set()
    for r in rows:
        k = staged_key(r.get("SourceFilename"))
        if k is None or k[1] not in files:
            t.add("pecmd:row_not_staged", {"source": r.get("SourceFilename")})
            continue
        seen.add(k[1])
        rel = files[k[1]]["relative_path"]
        evs = ev.get(rel, [])
        p = first(evs, "prefetch") or {}
        runs = sorted(
            (e["prefetch"]["run_slot"], wlp_time(e["time"].get("value")))
            for e in evs
            if e.get("prefetch", {}).get("kind") == "run"
        )
        ez_runs = [ez_time(r.get(c)) for c in ["LastRun"] + [f"PreviousRun{i}" for i in range(7)]]
        ez_runs = [x for x in ez_runs if x is not None]
        t.field("pecmd", "run_times", ez_runs, [x for _, x in runs], rel)
        t.field("pecmd", "executable", s(r.get("ExecutableName")), s(p.get("executable")), rel)
        h = s(p.get("prefetch_hash"))
        t.field("pecmd", "hash", s(r.get("Hash")).upper(), h[2:].lstrip("0").upper() if h.startswith("0x") else h, rel)
        t.field("pecmd", "run_count", s(r.get("RunCount")), s(p.get("run_count")), rel)
        vols = [
            (e["prefetch"]["volume"].get("device_path"), wlp_time(e["time"].get("value")))
            for e in evs
            if e.get("prefetch", {}).get("kind") == "volume_created"
        ]
        for i in (0, 1):
            name = s(r.get(f"Volume{i}Name"))
            if not name:
                continue
            ez = ez_time(r.get(f"Volume{i}Created"))
            got = [v for d, v in vols if d == name]
            t.field("pecmd", f"volume{i}_created", ez, got[0] if len(got) == 1 else (got or None), rel)
        # PECmd's CSV (and its --json, which writes the same row) has columns
        # for two volumes; past that it only sets Note. Count the rest.
        named = {s(r.get("Volume0Name")), s(r.get("Volume1Name"))}
        for d, v in vols:
            if d not in named:
                t.add("pecmd:volume_past_ez_csv_columns", {"file": rel, "device": d, "wlp": v, "ez_note": s(r.get("Note"))})
    for n, f in files.items():
        if n not in seen:
            t.add("pecmd:file_without_ez_row", {"file": f["relative_path"], "wlp": f["disposition"]})


LNK_FIELDS = [
    ("MachineID", "machine_id"),
    ("MachineMACAddress", "mac_address"),
]
LNK_STRINGS = [
    ("RelativePath", "relative_path"),
    ("WorkingDirectory", "working_directory"),
    ("Arguments", "arguments"),
    ("Name", "description"),
    ("IconLocation", "icon_location"),
]


def lnk_compare(t, tool, r, body, tracker, rel, strings=True):
    tt = (body or {}).get("target_times") or {}
    for col, k in (("TargetCreated", "created"), ("TargetModified", "modified"), ("TargetAccessed", "accessed")):
        t.field(tool, "target_" + k, ez_time(r.get(col)), wlp_time(tt.get(k)), rel)
    t.field(tool, "tracker_time", ez_time(r.get("TrackerCreatedOn")), tracker, rel)
    tr = (body or {}).get("tracker") or {}
    t.field(tool, "machine_id", s(r.get("MachineID")), s(tr.get("machine_id")), rel)
    t.field(tool, "mac_address", s(r.get("MachineMACAddress")).lower(), s(tr.get("mac_address")).lower(), rel)
    t.field(tool, "file_size", s(r.get("FileSize")), s((body or {}).get("file_size", "0" if body is None else "")), rel)
    t.field(tool, "local_path", ez_local_path(r), s((body or {}).get("local_path")), rel)
    if "NetworkPath" in r:  # LECmd only; JLECmd's CSV has no such column
        t.field(tool, "network_path", ez_network_path(r), s((body or {}).get("network_path")), rel)
    if strings:
        for col, k in LNK_STRINGS:
            if col in r:
                t.field(tool, k, s(r.get(col)), s((body or {}).get(k)), rel)


def compare_lecmd(t, rows, files, ev):
    seen = set()
    for r in rows:
        k = staged_key(r.get("SourceFile"))
        if k is None or k[1] not in files:
            t.add("lecmd:row_not_staged", {"source": r.get("SourceFile")})
            continue
        seen.add(k[1])
        rel = files[k[1]]["relative_path"]
        evs = ev.get(rel, [])
        body = first(evs, "lnk")
        lnk_compare(t, "lecmd", r, body, tracker_time(evs, "lnk", "tracker_created"), rel)
    for n, f in files.items():
        if n not in seen:
            t.add("lecmd:file_without_ez_row", {"file": f["relative_path"], "wlp": f["disposition"]})


def compare_jlecmd(t, auto, custom, files, ev):
    seen = set()
    for r in auto:
        k = staged_key(r.get("SourceFile"))
        if k is None or k[1] not in files:
            t.add("jlecmd:row_not_staged", {"source": r.get("SourceFile")})
            continue
        seen.add(k[1])
        rel = files[k[1]]["relative_path"]
        evs = ev.get(rel, [])
        try:
            num = int(r.get("EntryNumber") or "", 16)
        except ValueError:
            t.add("jlecmd_auto:entry_number_unparsed", {"file": rel, "ez": r.get("EntryNumber")})
            continue
        mine = [e for e in evs if (e.get("jump_list") or {}).get("entry_number") == num]
        dl = [e for e in mine if e["jump_list"]["kind"] == "destlist_entry"]
        tag = f"{rel}#{num:x}"
        t.field("jlecmd_auto", "last_used", ez_time(r.get("LastModified")),
                wlp_time(dl[0]["time"].get("value")) if len(dl) == 1 else (len(dl) or None), tag)
        t.field("jlecmd_auto", "tracker_time", ez_time(r.get("CreationTime")),
                tracker_time(mine, "jump_list", "destlist_tracker_created"), tag)
        jb = dl[0]["jump_list"] if dl else first(mine, "jump_list") or {}
        t.field("jlecmd_auto", "hostname", s(r.get("Hostname")), s(jb.get("hostname")), tag)
        t.field("jlecmd_auto", "pinned", s(r.get("PinStatus")).lower(), s(jb.get("pinned")).lower(), tag)
        link = None
        for e in mine:
            if e["jump_list"]["kind"] in ("target_times", "tracker_created", "shell_item_times"):
                link = e["jump_list"].get("link") or {k: v for k, v in e["jump_list"].items()}
                break
        tt = (link or {}).get("target_times") or {}
        for col, kk in (("TargetCreated", "created"), ("TargetModified", "modified"), ("TargetAccessed", "accessed")):
            t.field("jlecmd_auto", "target_" + kk, ez_time(r.get(col)), wlp_time(tt.get(kk)), tag)
    # Custom jump lists: CSV rows carry no link index, so compare per file as
    # multisets of what identifies a link.
    ez_c = collections.defaultdict(collections.Counter)
    for r in custom:
        k = staged_key(r.get("SourceFile"))
        if k is None or k[1] not in files:
            t.add("jlecmd:row_not_staged", {"source": r.get("SourceFile")})
            continue
        seen.add(k[1])
        ez_c[k[1]][(ez_time(r.get("TargetCreated")), ez_time(r.get("TargetModified")),
                    ez_time(r.get("TargetAccessed")), s(r.get("FileSize")),
                    ez_local_path(r))] += 1
    for n, f in files.items():
        if n not in seen:
            t.add("jlecmd:file_without_ez_row", {"file": f["relative_path"], "wlp": f["disposition"]})
            continue
        if n not in ez_c:
            continue
        rel = f["relative_path"]
        links = {}
        for e in ev.get(rel, []):
            j = e.get("jump_list") or {}
            if "link_index" in e["locator"]:
                links[(e["locator"].get("category"), e["locator"]["link_index"])] = j.get("link") or {}
        wl = collections.Counter()
        for b in links.values():
            tt = b.get("target_times") or {}
            wl[(wlp_time(tt.get("created")), wlp_time(tt.get("modified")), wlp_time(tt.get("accessed")),
                s(b.get("file_size")), s(b.get("local_path")))] += 1
        for key in set(ez_c[n]) | set(wl):
            a, b = ez_c[n][key], wl[key]
            both = min(a, b)
            for _ in range(both):
                t.add("jlecmd_custom:link:equal")
            for _ in range(a - both):
                cat = "jlecmd_custom:link:only_in_ez" + (":no_times" if key[:3] == (None, None, None) else "")
                t.add(cat, {"file": rel, "ez": key})
            for _ in range(b - both):
                t.add("jlecmd_custom:link:only_in_wlp", {"file": rel, "wlp": key})


def compare_rbcmd(t, rows, files, ev):
    ez_c = collections.defaultdict(collections.Counter)
    for r in rows:
        k = staged_key(r.get("SourceName"))
        if k is None or k[1] not in files:
            t.add("rbcmd:row_not_staged", {"source": r.get("SourceName")})
            continue
        ez_c[k[1]][(s(r.get("FileName")), s(r.get("FileSize")), ez_time(r.get("DeletedOn")))] += 1
    for n, f in files.items():
        rel = f["relative_path"]
        if n not in ez_c:
            t.add("rbcmd:file_without_ez_row", {"file": rel, "wlp": f["disposition"]})
            continue
        wl = collections.Counter(
            (s(e["recycle_bin"].get("original_path")), s(e["recycle_bin"].get("file_size")),
             wlp_time(e["time"].get("value")))
            for e in ev.get(rel, [])
            if "recycle_bin" in e
        )
        for key in set(ez_c[n]) | set(wl):
            a, b = ez_c[n][key], wl[key]
            both = min(a, b)
            for _ in range(both):
                t.add("rbcmd:entry:equal")
            for _ in range(a - both):
                t.add("rbcmd:entry:only_in_ez", {"file": rel, "ez": key})
            for _ in range(b - both):
                t.add("rbcmd:entry:only_in_wlp", {"file": rel, "wlp": key})


def compare(out, dest, csvdir, expect=None, observed=None):
    mapping = json.load(open(os.path.join(dest, "map.json"), encoding="utf-8"))
    ev = wlp_events(out)
    t = Tally()
    compare_pecmd(t, read_csvs(os.path.join(csvdir, "pecmd")), mapping["pecmd"], ev)
    compare_lecmd(t, read_csvs(os.path.join(csvdir, "lecmd")), mapping["lecmd"], ev)
    compare_jlecmd(t, read_csvs(os.path.join(csvdir, "jlecmd"), "_AutomaticDestinations.csv"),
                   read_csvs(os.path.join(csvdir, "jlecmd"), "_CustomDestinations.csv"), mapping["jlecmd"], ev)
    compare_rbcmd(t, read_csvs(os.path.join(csvdir, "rbcmd")), mapping["rbcmd"], ev)
    result = {
        "staged": {k: len(v) for k, v in mapping.items()},
        "categories": dict(sorted(t.counts.items())),
        "examples": {k: v for k, v in sorted(t.examples.items())},
    }
    rc = 0
    if expect:
        exp = json.load(open(expect, encoding="utf-8"))
        want = exp["categories"]
        expl = exp["explanations"]
        result["unexplained"] = sorted(
            c for c in t.counts if not c.endswith((":equal", ":both_empty")) and c not in expl)
        result["count_differences"] = {
            c: {"expected": want.get(c, 0), "observed": t.counts.get(c, 0)}
            for c in sorted(set(want) | set(t.counts))
            if want.get(c, 0) != t.counts.get(c, 0)
        }
        if result["unexplained"] or result["count_differences"]:
            rc = 1
    if observed:
        with open(observed, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=1, ensure_ascii=False)
    print(json.dumps({k: result[k] for k in result if k != "examples"}, indent=1, ensure_ascii=False))
    return rc


def main(argv):
    if len(argv) >= 5 and argv[1] == "stage":
        stage(argv[2], argv[3], argv[4])
        return 0
    if len(argv) >= 5 and argv[1] == "compare":
        opt = lambda n: argv[argv.index(n) + 1] if n in argv else None
        return compare(argv[2], argv[3], argv[4], opt("--expect"), opt("--observed"))
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
