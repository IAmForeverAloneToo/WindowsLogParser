"""Compare WLP's registry value-parser events with Plaso's Windows Registry
plugins on the same hives (test tooling only; Plaso is a reference, never run
or linked by WLP).

usage: python -I tools/registry-eval/plaso_artifacts.py <wlp timeline.jsonl> <plaso json_line> <input-root>
           [--expect expected.json --name NAME]

<plaso json_line> is `psort -a -o json_line` output (-a keeps every event;
psort drops duplicates otherwise) for `log2timeline --parsers winreg` on
<input-root>, the directory WLP was given.

Both sides are joined on exact values, never on text rendering:
  - the hive file (Plaso's path spec location made relative to <input-root>)
  - the time to the 100 ns tick (Plaso's FILETIME integer from its date_time,
    or its microsecond timestamp for POSIX and FAT times, which are whole
    seconds); "none" for an event without a time
  - the key path (WLP's, relative to the hive root, must end Plaso's, which
    adds the hive's mount point such as HKEY_LOCAL_MACHINE\\System)
  - the entry's identity in each plugin's own terms (cache entry and path,
    value name, file path, shell item name, device instance)
  - the meaning of the time (Plaso's timestamp_desc against WLP's time field)

Every Plaso event of a compared data type and every WLP value-parser event
ends up in exactly one named category. With --expect, the counts must equal
the recorded ones for NAME and every category must have an explanation;
otherwise the run fails.
"""
import collections
import json
import sys

EPOCH_DIFF = 116444736000000000

# Plaso data type -> comparison family
FAMILIES = {
    "windows:registry:appcompatcache": "appcompatcache",
    "windows:registry:amcache": "amcache_file",
    "windows:registry:amcache:programs": "amcache_program",
    "windows:registry:bam": "bam",
    "windows:registry:userassist": "userassist",
    "windows:registry:run": "run",
    "windows:registry:boot_execute": "boot_execute",
    "windows:registry:winlogon": "winlogon",
    "windows:registry:service": "service",
    "windows:registry:usb": "usb",
    "windows:registry:usbstor:instance": "usbstor",
    "windows:registry:bagmru": "bagmru_key",
}

# WLP time field -> the Plaso timestamp_desc for the same time
DESC = {
    "appcompatcache file modification time": "File Last Modification Time",
    "appcompatcache last update time": "Last Time Executed",
    "bam last execution time": "Last Time Executed",
    "userassist last execution time": "Last Time Executed",
    "amcache file modification time": "Content Modification Time",
    "amcache file creation time": "Creation Time",
    "amcache link time": "Link Time",
    "amcache value 17 time": "Content Modification Time",
    "amcache program installation time": "Installation Time",
    "shell item modification time": "Content Modification Time",
    "shell item creation time": "Creation Time",
    "shell item access time": "Last Access Time",
    "device install date": "Installation Time",
    "device first install date": "Installation Time",
    "device last arrival date": "Last Connection Time",
    "device last removal date": "Last Disconnect Time",
    "device firmware date": "Compile Time",
    "key last-write time": "Content Modification Time",
}


def plaso_ticks(d):
    dt = d.get("date_time") or {}
    cls = dt.get("__class_name__")
    if cls == "NotSet" or d.get("timestamp_desc") == "Not a time":
        return None
    if cls == "Filetime":
        return dt["timestamp"]
    return d["timestamp"] * 10 + EPOCH_DIFF


def rel_of(d, root):
    ps = d.get("pathspec") or {}
    while ps.get("parent") and not ps.get("location"):
        ps = ps["parent"]
    loc = ps.get("location", "")
    root = root.rstrip("/") + "/"
    return loc[len(root):] if loc.startswith(root) else loc


def suffix_ok(plaso_key, wlp_key):
    p, w = (plaso_key or "").lower(), wlp_key.lower()
    return p == w or p.endswith("\\" + w)


class Matcher:
    """Multiset join of (rel, ticks, identity...) keys, with a key-path suffix check."""

    def __init__(self):
        self.p = collections.defaultdict(list)

    def add(self, k, keypath, item):
        self.p[k].append([keypath, item, False])

    def take(self, k, wlp_key):
        for c in self.p.get(k, []):
            if not c[2] and (wlp_key is None or c[0] is None or suffix_ok(c[0], wlp_key)):
                c[2] = True
                return c[1]
        return None

    def left(self):
        for k, lst in self.p.items():
            for kp, item, used in lst:
                if not used:
                    yield k, kp, item


def compare(wlp_path, plaso_path, root):
    cat = collections.Counter()
    examples = collections.defaultdict(list)

    replayed = set()
    plaso_rels = set()

    def note(c, ex=None, n=1):
        # WLP read a hive with its transaction logs applied, Plaso the primary
        # file alone: the two read different bytes, so the entries that are
        # in one only are named for that
        if ex is not None and ex[0] not in plaso_rels and "_only_in_wlp" in c:
            c = c.replace("_only_in_wlp", "_only_in_wlp_hive_not_read_by_plaso", 1)
        if ex is not None and ex[0] in replayed:
            c = c.replace("_only_in_", "_replayed_hive_only_in_", 1).replace("_not_matched", "_replayed_hive_not_matched", 1)
        cat[c] += n
        if ex is not None and len(examples[c]) < 3:
            examples[c].append(ex)

    plaso = collections.defaultdict(list)
    with open(plaso_path, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            plaso_rels.add(rel_of(d, root))
            dt = d.get("data_type", "")
            fam = FAMILIES.get(dt)
            if fam is None and dt == "windows:shell_item:file_entry" and "bagmru" in (d.get("parser") or ""):
                fam = "shellbag_item"
            if fam is None:
                continue
            d["_rel"] = rel_of(d, root)
            d["_ticks"] = plaso_ticks(d)
            plaso[fam].append(d)

    wlp = collections.defaultdict(list)
    keys_lw = {}
    with open(wlp_path, encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            r = o.get("registry")
            if not r:
                continue
            rel = o["source"]["relative_path"]
            if o["locator"].get("image") == "recovered":
                replayed.add(rel)
            if r["event_type"] == "key_last_write":
                t = o["time"]
                keys_lw[(rel, r["key_path"].lower())] = t.get("filetime")
                continue
            o["_rel"] = rel
            o["_ticks"] = o["time"].get("filetime") if o["time"]["status"] == "valid" else None
            wlp[r["event_type"]].append(o)

    def wkey(o):
        return o["registry"]["key_path"]

    def wdesc(o):
        return DESC.get(o["time"]["field"], o["time"]["field"]) if o["_ticks"] is not None else "Not a time"

    # ------------------------------------------------ AppCompatCache
    m = Matcher()
    lw_rows = Matcher()
    for d in plaso["appcompatcache"]:
        k = (d["_rel"], d["_ticks"], d.get("path"), d.get("entry_index"))
        if d["timestamp_desc"] == "Registry Last Written Time":
            lw_rows.add(k, d.get("key_path"), d)
        else:
            m.add(k + (d["timestamp_desc"],), d.get("key_path"), d)
    seen_entries = set()
    for o in wlp["appcompatcache_entry"]:
        p = o["registry"]["parsed"]
        k = (o["_rel"], o["_ticks"], p.get("path"), p.get("entry_index"))
        if m.take(k + (wdesc(o),), wkey(o)) is not None:
            note("appcompatcache_equal")
        elif p.get("header_first_field") is not None:
            # the header's first field is not one Plaso knows; WLP found the
            # format by the cache entry signature at offset 128
            note("appcompatcache_only_in_wlp_format_found_by_entry_signature:" + p.get("format", "?"))
        elif o["_ticks"] is None:
            note("appcompatcache_only_in_wlp_no_time:" + p.get("format", "?"), [o["_rel"], wkey(o), p.get("entry_index"), p.get("path")])
        else:
            note("appcompatcache_only_in_wlp:" + p.get("format", "?"), [o["_rel"], wkey(o), p.get("entry_index"), p.get("path"), o["time"]["value"]])
        ent = (o["_rel"], wkey(o).lower(), p.get("entry_index"))
        if ent not in seen_entries:
            seen_entries.add(ent)
            klw = o["registry"]["key_last_write"].get("filetime")
            if lw_rows.take((o["_rel"], klw, p.get("path"), p.get("entry_index")), wkey(o)) is not None:
                note("appcompatcache_plaso_per_entry_key_time_equals_wlp_key_last_write")
    for k, kp, d in m.left():
        note("appcompatcache_only_in_plaso:" + d["timestamp_desc"], [k[0], kp, k[3], k[2], k[1]])
    for k, kp, d in lw_rows.left():
        note("appcompatcache_only_in_plaso:Registry Last Written Time", [k[0], kp, k[3], k[2], k[1]])

    # ------------------------------------------------ UserAssist
    # Plaso numbers format 5 entries 1, 2, ... in value order, skipping
    # UEME_CTLSESSION (which neither side reports); format 3 entries carry no
    # number, so they are joined on the decoded name, which Plaso does not
    # rewrite for format 3. WLP's entry_index is the value's position in the
    # key, so its rank among the key's entries gives Plaso's number.
    m = Matcher()
    for d in plaso["userassist"]:
        ident = d.get("entry_index") if d.get("entry_index") is not None else d.get("value_name")
        m.add((d["_rel"], d["_ticks"], ident), d.get("key_path"), d)
    by_key = collections.defaultdict(list)
    for o in wlp["userassist_entry"]:
        by_key[(o["_rel"], wkey(o))].append(o)
    for lst in by_key.values():
        lst.sort(key=lambda o: o["locator"]["entry_index"])
        for rank, o in enumerate(lst, 1):
            p = o["registry"]["parsed"]
            v5 = p.get("format_version") == 5
            d = m.take((o["_rel"], o["_ticks"], rank if v5 else p.get("name")), wkey(o))
            if d is None:
                note("userassist_only_in_wlp", [o["_rel"], wkey(o), p.get("name"), o["time"].get("value")])
                continue
            diffs = []
            if v5:
                if d.get("number_of_executions") != p.get("run_count"):
                    diffs.append("run_count")
                if d.get("application_focus_count") != p.get("focus_count"):
                    diffs.append("focus_count")
                if d.get("application_focus_duration") != p.get("focus_time_ms"):
                    diffs.append("focus_time")
            elif d.get("number_of_executions") != p.get("run_count"):
                # Plaso subtracts 5 only from a count above 5
                raw = p.get("run_count_raw")
                diffs.append("run_count_raw_at_most_5" if raw is not None and raw <= 5 and d.get("number_of_executions") == raw else "run_count")
            if d.get("value_name") != p.get("name"):
                if not p.get("known_folder"):
                    diffs.append("name")
                elif (d.get("value_name") or "").lower() == (p.get("name_with_known_folder_path") or "").lower():
                    diffs.append("name_keeps_guid_path_equal_ignoring_case")
                else:
                    # both substitute a path for the GUID, from different tables
                    diffs.append("known_folder_path_differs:" + p["known_folder"])
            if diffs:
                note("userassist_equal_but:" + "+".join(diffs), [o["_rel"], d.get("value_name"), p.get("name"), d.get("number_of_executions"), p.get("run_count")])
            else:
                note("userassist_equal")
    for k, kp, d in m.left():
        note("userassist_only_in_plaso", [k[0], kp, d.get("value_name"), k[1]])

    # ------------------------------------------------ BAM
    m = Matcher()
    for d in plaso["bam"]:
        # Plaso's bam events carry no key path: the SID key's name instead
        m.add((d["_rel"], d["_ticks"], d.get("user_identifier"), d.get("path")), None, d)
    for o in wlp["bam_entry"]:
        p = o["registry"]["parsed"]
        if m.take((o["_rel"], o["_ticks"], p.get("sid"), p.get("path")), None) is not None:
            note("bam_equal")
        else:
            note("bam_only_in_wlp:" + p.get("service", "?"), [o["_rel"], wkey(o), p.get("path"), o["time"].get("value")])
    for k, kp, d in m.left():
        note("bam_only_in_plaso", [k[0], k[2], k[3], k[1]])

    # ------------------------------------------------ services
    m = Matcher()
    for d in plaso["service"]:
        m.add((d["_rel"], d["_ticks"]), d.get("key_path"), d)
    for o in wlp["service"]:
        d = m.take((o["_rel"], o["_ticks"]), wkey(o))
        if d is None:
            note("service_only_in_wlp", [o["_rel"], wkey(o)])
            continue
        p = o["registry"]["parsed"]
        diffs = [f for f, g in (("service_type", "service_type"), ("start_type", "start_type"),
                                ("image_path", "image_path"), ("object_name", "object_name"),
                                ("service_dll", "service_dll"), ("error_control", "error_control"))
                 if d.get(f) != p.get(g)]
        note("service_equal" if not diffs else "service_equal_but:" + "+".join(diffs),
             None if not diffs else [o["_rel"], wkey(o), {f: (d.get(f), p.get(f)) for f in diffs}])
    for k, kp, d in m.left():
        note("service_only_in_plaso", [k[0], kp])

    # ------------------------------------------------ Run keys, BootExecute, Winlogon
    m = Matcher()
    for d in plaso["run"]:
        for e in d.get("entries") or []:
            name = e.split(": ", 1)[0]
            m.add((d["_rel"], d["_ticks"], name.lower()), d.get("key_path"), ("run", e))
    for d in plaso["boot_execute"]:
        m.add((d["_rel"], d["_ticks"], "bootexecute"), d.get("key_path"), ("boot_execute", d.get("value")))
    for d in plaso["winlogon"]:
        m.add((d["_rel"], d["_ticks"], (d.get("application") or "").lower()), d.get("key_path"), ("winlogon", d))
    for o in wlp["autostart_entry"]:
        p = o["registry"]["parsed"]
        if m.take((o["_rel"], o["_ticks"], (p.get("name") or "").lower()), wkey(o)) is not None:
            note("autostart_equal:" + p["location"])
        else:
            note("autostart_only_in_wlp:" + p["location"], [o["_rel"], wkey(o), p.get("name")])
    for k, kp, d in m.left():
        note("autostart_only_in_plaso:" + d[0], [k[0], kp, k[2]])

    # ------------------------------------------------ Amcache
    m = Matcher()
    for d in plaso["amcache_file"]:
        m.add((d["_rel"], d["_ticks"], (d.get("full_path") or "").lower(), d["timestamp_desc"]), None, d)
    for o in wlp["amcache_file"]:
        p = o["registry"]["parsed"]
        path = (p.get("path") or p.get("full_path") or "").lower()
        if m.take((o["_rel"], o["_ticks"], path, wdesc(o)), None) is not None:
            note("amcache_file_equal:" + o["time"]["field"])
        else:
            note("amcache_file_only_in_wlp:%s:%s" % (p.get("format"), o["time"]["field"]),
                 [o["_rel"], wkey(o), path, o["time"].get("value")])
    for k, kp, d in m.left():
        note("amcache_file_only_in_plaso:" + d["timestamp_desc"], [k[0], k[2], k[1]])
    m = Matcher()
    for d in plaso["amcache_program"]:
        m.add((d["_rel"], d["_ticks"], d.get("name")), None, d)
    for o in wlp["amcache_program"]:
        p = o["registry"]["parsed"]
        if m.take((o["_rel"], o["_ticks"], p.get("name")), None) is not None:
            note("amcache_program_equal:" + o["time"]["field"])
        else:
            note("amcache_program_only_in_wlp:%s:%s" % (p.get("format"), o["time"]["field"]),
                 [o["_rel"], wkey(o), p.get("name"), o["time"].get("value")])
    for k, kp, d in m.left():
        note("amcache_program_only_in_plaso", [k[0], k[2], k[1]])

    # ------------------------------------------------ shellbags
    m = Matcher()
    for d in plaso["shellbag_item"]:
        m.add((d["_rel"], d["_ticks"], d.get("long_name") or d.get("name"), d["timestamp_desc"]), d.get("origin"), d)
    for o in wlp["shellbag_entry"]:
        p = o["registry"]["parsed"]
        items = [i for i in p.get("items", []) if i.get("kind") in ("file_entry", "delegate_file_entry")]
        if o["_ticks"] is None:
            note("shellbag_no_time_in_wlp:" + ("+".join(sorted({i.get("kind", "?") for i in p.get("items", [])})) or "no_items"), [o["_rel"]])
            continue
        name = (items[-1].get("long_name") or items[-1].get("primary_name")) if items else None
        if m.take((o["_rel"], o["_ticks"], name, wdesc(o)), wkey(o)) is not None:
            note("shellbag_item_time_equal")
        else:
            note("shellbag_item_time_only_in_wlp", [o["_rel"], wkey(o), o["registry"].get("value_name"), name, o["time"]["field"], o["time"]["value"]])
    for k, kp, d in m.left():
        note("shellbag_item_time_only_in_plaso", [k[0], kp, k[2], k[3], k[1]])
    for d in plaso["bagmru_key"]:
        kp = d.get("key_path") or ""
        found = [t for (rel, key), t in keys_lw.items() if rel == d["_rel"] and suffix_ok(kp, key) and t == d["_ticks"]]
        note("bagmru_plaso_key_row_equals_wlp_key_last_write" if found else "bagmru_plaso_key_row_not_matched",
             [d["_rel"], kp, d["_ticks"]])

    # ------------------------------------------------ USB
    m = Matcher()
    for d in plaso["usb"]:
        kp = "%s\\%s\\%s" % (d.get("key_path"), d.get("subkey_name"), d.get("serial"))
        m.add((d["_rel"], d["_ticks"], "Last Connection Time"), kp, d)
    for d in plaso["usbstor"]:
        m.add((d["_rel"], d["_ticks"], d["timestamp_desc"]), d.get("key_path"), d)
    for o in wlp["usb_device"]:
        p = o["registry"]["parsed"]
        bus = p.get("bus")
        desc = wdesc(o)
        if bus == "usb" and o["time"]["field"] == "key last-write time":
            desc = "Last Connection Time"  # Plaso's name for the instance key's last-write time
        if m.take((o["_rel"], o["_ticks"], desc), wkey(o)) is not None:
            note("usb_equal:%s:%s" % (bus, o["time"]["field"]))
        else:
            note("usb_only_in_wlp:%s:%s" % (bus, o["time"]["field"]), [o["_rel"], wkey(o), o["time"].get("value")])
    for k, kp, d in m.left():
        note("usb_only_in_plaso:%s:%s" % (d["data_type"], d["timestamp_desc"]), [k[0], kp, k[1]])

    return cat, examples


def main():
    wlp_path, plaso_path, root = sys.argv[1:4]
    cat, examples = compare(wlp_path, plaso_path, root)
    res = {"categories": dict(sorted(cat.items())), "examples": dict(sorted(examples.items()))}
    rc = 0
    if "--expect" in sys.argv:
        exp = json.load(open(sys.argv[sys.argv.index("--expect") + 1], encoding="utf-8"))
        want = exp[sys.argv[sys.argv.index("--name") + 1]]["categories"]
        expl = exp["explanations"]
        got = {k: v for k, v in cat.items() if v}
        res["unexplained"] = sorted(k for k in got if k not in expl and k.split(":")[0] not in expl)
        res["count_differences"] = {k: [got.get(k, 0), want.get(k, 0)]
                                    for k in sorted(set(got) | set(want)) if got.get(k, 0) != want.get(k, 0)}
        rc = 1 if res["unexplained"] or res["count_differences"] else 0
    print(json.dumps(res, indent=1, ensure_ascii=False, default=str))
    return rc


if __name__ == "__main__":
    sys.exit(main())
