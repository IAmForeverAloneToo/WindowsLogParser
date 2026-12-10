"""Compare WLP's registry value-parser events with regipy's plugins on the
same hives (test tooling only; regipy is a reference, never run or linked by
WLP). Run it with the Python that has regipy installed
(tools/registry-eval/requirements-regipy.txt).

usage: python -I tools/registry-eval/regipy_artifacts.py <wlp timeline.jsonl> <input-root>
           [--expect expected.json --name NAME]

For every hive in WLP's output it runs these regipy plugins in-process (the
same calls as `regipy-plugins-run`, with --continue-on-error):
shimcache, amcache, background_activity_moderator, user_assist,
ntuser_shellbag_plugin, usrclass_shellbag_plugin, ntuser_persistence,
software_plugin, services, usbstor_plugin, usb_devices,
image_file_execution_options and appinit_dlls.

regipy turns FILETIMEs into Python datetimes (microseconds, rounded), so
times are compared to the microsecond: WLP's 100 ns tick count divided by 10
may differ from regipy's by at most 1 us. Every regipy entry and every WLP
value-parser event of a compared kind ends up in exactly one named category.
With --expect, the counts must equal the recorded ones for NAME and every
category must be explained; otherwise the run fails.
"""
import collections
import datetime
import json
import logging
import os
import re
import sys

from regipy.plugins.utils import run_relevant_plugins
from regipy.registry import RegistryHive

PLUGINS = [
    "shimcache", "amcache", "background_activity_moderator", "user_assist",
    "ntuser_shellbag_plugin", "usrclass_shellbag_plugin", "ntuser_persistence",
    "software_plugin", "services", "usbstor_plugin", "usb_devices",
    "image_file_execution_options", "appinit_dlls",
]
EPOCH = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def us_of(text):
    """regipy's ISO time as microseconds since 1601, or None."""
    if not text or not isinstance(text, str):
        return None
    try:
        t = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=datetime.timezone.utc)
    d = t - EPOCH
    return (d.days * 86400 + d.seconds) * 1_000_000 + d.microseconds


def same_time(ticks, us):
    if us == 0:
        # regipy prints a zero FILETIME as 1601-01-01; WLP marks it as not set
        us = None
    if ticks is None or us is None:
        return ticks is None and us is None
    return abs(ticks / 10 - us) <= 1


def ticks_of(t):
    return t.get("filetime") if t and t.get("status") == "valid" else None


def norm_key(p):
    return (p or "").strip("\\").lower()


def main():
    logging.disable(logging.CRITICAL)
    wlp_path, root = sys.argv[1:3]
    cat = collections.Counter()
    examples = collections.defaultdict(list)

    def note(c, ex=None):
        cat[c] += 1
        if ex is not None and len(examples[c]) < 3:
            examples[c].append(ex)

    events = collections.defaultdict(lambda: collections.defaultdict(list))
    keys = collections.defaultdict(dict)  # rel -> lower key path -> (lw ticks, value names)
    replayed = set()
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
                keys[rel][r["key_path"].lower()] = (ticks_of(o["time"]), {v["name"].lower() for v in r["values"]})
            else:
                events[rel][r["event_type"]].append(o)

    # keys whose subkeys WLP could not all read (reported in errors.jsonl)
    unreadable = collections.defaultdict(set)
    err_path = os.path.join(os.path.dirname(wlp_path), "errors.jsonl")
    if os.path.exists(err_path):
        with open(err_path, encoding="utf-8") as f:
            for line in f:
                o = json.loads(line)
                if o.get("code") == "registry.subkeys_unreadable":
                    m = re.match(r'key "(.*)" declares', o.get("message", ""))
                    if m:
                        kp = m.group(1).encode().decode("unicode_escape")
                        unreadable[o["source"]["relative_path"]].add(norm_key(kp))

    for rel in sorted(keys):
        if rel in replayed:
            # WLP read this hive with its transaction logs applied and regipy
            # reads the primary file: not comparable entry for entry
            note("hive_skipped_replayed_by_wlp", [rel])
            continue
        try:
            hive = RegistryHive(os.path.join(root, rel))
            res = run_relevant_plugins(hive, as_json=True, plugins=PLUGINS, continue_on_error=True)
        except Exception as e:  # regipy cannot open the hive at all
            note("hive_not_read_by_regipy", [rel, str(e)[:120]])
            continue
        ev = events[rel]
        for name, out in sorted(res.items()):
            if isinstance(out, dict) and set(out) == {"error"}:
                note("regipy_plugin_error:" + name, [rel, out["error"][:160]])
        compare_hive(rel, res, ev, keys[rel], note, unreadable[rel])

    out = {"categories": dict(sorted(cat.items())), "examples": dict(sorted(examples.items()))}
    rc = 0
    if "--expect" in sys.argv:
        exp = json.load(open(sys.argv[sys.argv.index("--expect") + 1], encoding="utf-8"))
        want = exp[sys.argv[sys.argv.index("--name") + 1]]["categories"]
        expl = exp["explanations"]
        got = {k: v for k, v in cat.items() if v}
        out["unexplained"] = sorted(k for k in got if k not in expl and k.split(":")[0] not in expl)
        out["count_differences"] = {k: [got.get(k, 0), want.get(k, 0)]
                                    for k in sorted(set(got) | set(want)) if got.get(k, 0) != want.get(k, 0)}
        rc = 1 if out["unexplained"] or out["count_differences"] else 0
    print(json.dumps(out, indent=1, ensure_ascii=False, default=str))
    return rc


def ok_list(v):
    return v if isinstance(v, list) else []


def compare_hive(rel, res, ev, keys, note, unreadable):
    # ---------------- ShimCache: (path, modification time to the second);
    # regipy's ShimCacheParser prints whole seconds
    if "shimcache" in res:
        w = collections.Counter()
        for o in ev["appcompatcache_entry"]:
            p = o["registry"]["parsed"]
            mt = p.get("file_modification_time") or {}
            if mt.get("raw") == "0" and p.get("format", "").startswith("10"):
                # regipy's read_win10_entries skips an entry whose time is
                # zero ("unrecognized Microsoft App entry format")
                note("shimcache_only_in_wlp_zero_time_skipped_by_regipy")
                continue
            t = ticks_of(mt)
            w[(p.get("path"), None if t is None else t // 10_000_000)] += 1
        g = collections.Counter()
        for e in ok_list(res["shimcache"]):
            us = us_of(e.get("last_mod_date"))
            # regipy prints an empty path as "None" and a zero FILETIME as 1601
            path = "" if e.get("path") == "None" else e.get("path")
            g[(path, None if not us else us // 1_000_000)] += 1
        both = w & g
        for k, n in both.items():
            cat_n(note, "shimcache_equal", n)
        for k, n in (w - g).items():
            for _ in range(n):
                note("shimcache_only_in_wlp", [rel, k[0], k[1]])
        for k, n in (g - w).items():
            for _ in range(n):
                note("shimcache_only_in_regipy", [rel, k[0], k[1]])

    # ---------------- Amcache file entries: one regipy entry per file key
    if "amcache" in res:
        by_key = collections.defaultdict(list)
        for o in ev["amcache_file"]:
            p = o["registry"]["parsed"]
            path = (p.get("path") or p.get("full_path") or "").lower()
            by_key[(path, o["registry"]["key_last_write"].get("filetime"))].append(o)
        used = set()
        for e in ok_list(res["amcache"]):
            if not isinstance(e, dict):
                continue
            path = (e.get("full_path") or e.get("lower_case_long_path") or "").lower()
            lw = us_of(e.get("timestamp"))
            cand = [k for k in by_key if k[0] == path and k not in used and same_time(k[1], lw)]
            if not cand:
                note("amcache_only_in_regipy", [rel, path, e.get("timestamp")])
                continue
            k = cand[0]
            used.add(k)
            p = by_key[k][0]["registry"]["parsed"]
            diffs = []
            for ours, theirs in (("file_modification_time", "last_modified_timestamp"),
                                 ("file_creation_time", "created_timestamp"),
                                 ("value_17_time", "last_modified_timestamp_2")):
                if not same_time(ticks_of(p.get(ours)), us_of(e.get(theirs))):
                    diffs.append(theirs)
            if (e.get("sha1") or None) != (p.get("sha1") or None):
                diffs.append("sha1")
            note("amcache_equal" if not diffs else "amcache_equal_but:" + "+".join(diffs),
                 None if not diffs else [rel, path, {d: e.get(d) for d in diffs}])
        for k, lst in by_key.items():
            if k not in used:
                note("amcache_only_in_wlp:" + lst[0]["registry"]["parsed"].get("format", "?"), [rel, k[0]])

    # ---------------- BAM: (SID, executable, time)
    if "background_activity_moderator" in res:
        w = collections.defaultdict(list)
        for o in ev["bam_entry"]:
            p = o["registry"]["parsed"]
            w[(p.get("sid"), p.get("path"), norm_key(o["registry"]["key_path"]))].append(ticks_of(o["time"]))
        for e in ok_list(res["background_activity_moderator"]):
            k = (e.get("sid"), e.get("executable"), norm_key(e.get("key_path")))
            lst = w.get(k, [])
            hit = next((t for t in lst if same_time(t, us_of(e.get("timestamp")))), "none")
            if hit == "none":
                note("bam_only_in_regipy", [rel, k, e.get("timestamp")])
            else:
                lst.remove(hit)
                note("bam_equal")
        for k, lst in w.items():
            for _ in lst:
                note("bam_only_in_wlp:" + k[2].split("\\")[2], [rel, k])

    # ---------------- UserAssist: matched on the name as regipy would print it
    # (regipy swaps a known folder GUID for its own path, first match only),
    # then the time and the run count.
    if "user_assist" in res:
        from regipy.plugins.ntuser.user_assist import GUID_TO_PATH_MAPPINGS, GUIDS

        def as_regipy(name):
            for g, path in GUID_TO_PATH_MAPPINGS.items():
                if g in name:
                    return name.replace(g, path)
            return name

        # regipy's GUIDS list names the Windows XP and Windows 7 keys twice,
        # so it reads each of those keys twice: expect every WLP entry once
        # per listing, and count the second reading separately
        w = collections.defaultdict(list)
        for o in ev["userassist_entry"]:
            p = o["registry"]["parsed"]
            for copy in range(max(1, GUIDS.count(p.get("guid")))):
                w[as_regipy(p.get("name") or "")].append((copy, o))
        for e in ok_list(res["user_assist"]):
            lst = sorted(w.get(e.get("name"), []), key=lambda c: c[0])
            us = us_of(e.get("timestamp"))
            hit = next((c for c in lst if same_time(ticks_of(c[1]["time"]), us)), None)
            if hit is None:
                note("userassist_only_in_regipy", [rel, e.get("name"), e.get("timestamp"), e.get("run_counter")])
                continue
            w[e.get("name")].remove(hit)
            if hit[0] > 0:
                note("userassist_regipy_second_reading_of_key_listed_twice")
                continue
            hit = hit[1]
            p = hit["registry"]["parsed"]
            diffs = []
            if p.get("format_version") == 3:
                # regipy subtracts 5 from every v3 count, WLP floors at zero
                if e.get("run_counter") != p.get("run_count_raw", 0) - 5:
                    diffs.append("run_count")
                elif e.get("run_counter") != p.get("run_count"):
                    diffs.append("run_count_raw_below_5")
            elif e.get("run_counter") != p.get("run_count"):
                diffs.append("run_count")
            if p.get("focus_count") is not None and e.get("focus_count") != p.get("focus_count"):
                diffs.append("focus_count")
            if p.get("focus_time_ms") is not None and e.get("total_focus_time_ms") != p.get("focus_time_ms"):
                diffs.append("focus_time")
            note("userassist_equal" if not diffs else "userassist_equal_but:" + "+".join(diffs),
                 None if not diffs else [rel, e.get("name"), e.get("run_counter"), p.get("run_count_raw", p.get("run_count"))])
        for lst in w.values():
            for copy, o in lst:
                p = o["registry"]["parsed"]
                note("userassist_only_in_wlp:v%s" % p.get("format_version"), [rel, p.get("name"), o["time"].get("value"), p.get("run_count")])

    # ---------------- shellbags: (key path, value name) and the three item times
    for plug in ("ntuser_shellbag_plugin", "usrclass_shellbag_plugin"):
        if plug not in res:
            continue
        w = {}
        for o in ev["shellbag_entry"]:
            r = o["registry"]
            w.setdefault((norm_key(r["key_path"]), r["value_name"]), o)
        for e in ok_list(res[plug]):
            k = (norm_key(e.get("reg_path")), e.get("value_name"))
            o = w.pop(k, None)
            if o is None:
                note("shellbag_only_in_regipy", [rel, k, e.get("path")])
                continue
            p = o["registry"]["parsed"]
            diffs = [n for n in ("modification_time", "creation_time", "access_time")
                     if not same_time(ticks_of(p.get(n)), us_of(e.get(n)))]
            note("shellbag_equal" if not diffs else "shellbag_equal_but:" + "+".join(diffs),
                 None if not diffs else [rel, k, {n: (e.get(n), (p.get(n) or {}).get("value")) for n in diffs}])
        for k, o in w.items():
            root = o["registry"]["parsed"].get("bagmru_root", "")
            if (plug == "ntuser_shellbag_plugin") == root.startswith("software\\") and not root.startswith("software\\classes"):
                note("shellbag_only_in_wlp:" + root, [rel, k])

    # ---------------- Run keys and other autostarts: (key, value name) at the key time
    w = collections.defaultdict(list)
    for o in ev["autostart_entry"]:
        r = o["registry"]
        w[(norm_key(r["key_path"]), (r.get("value_name") or "").lower())].append(o)
    seen_any = False
    for plug in ("ntuser_persistence", "software_plugin"):
        out = res.get(plug)
        if not isinstance(out, dict) or "error" in out:
            continue
        seen_any = True
        for kp, rec in out.items():
            for v in rec.get("values", []):
                cands = [k for k in w if (k[0] == norm_key(kp) or k[0].endswith("\\" + norm_key(kp))
                                           or norm_key(kp).endswith("\\" + k[0])) and k[1] == (v.get("name") or "").lower()]
                hit = None
                for k in cands:
                    for o in w[k]:
                        if same_time(ticks_of(o["registry"]["key_last_write"]), us_of(rec.get("timestamp"))):
                            hit = (k, o)
                            break
                    if hit:
                        break
                if hit is None:
                    note("autostart_only_in_regipy", [rel, kp, v.get("name")])
                else:
                    w[hit[0]].remove(hit[1])
                    note("autostart_equal")
    for e in ok_list(res.get("appinit_dlls")):
        # regipy reports the key when AppInit_DLLs names something or
        # LoadAppInit_DLLs is 1; WLP takes a non-empty AppInit_DLLs
        k = (norm_key(e.get("key_path")), "appinit_dlls")
        lst = w.get(k, [])
        hit = next((o for o in lst if same_time(ticks_of(o["registry"]["key_last_write"]), us_of(e.get("last_write")))), None)
        if hit is not None:
            lst.remove(hit)
            note("autostart_equal:appinit_dlls")
        elif not e.get("appinit_dlls"):
            note("autostart_regipy_appinit_empty_list_with_load_flag")
        else:
            note("autostart_only_in_regipy:appinit_dlls", [rel, k])
    if seen_any:
        for k, lst in w.items():
            for o in lst:
                note("autostart_only_in_wlp:" + o["registry"]["parsed"]["location"], [rel, k])

    # ---------------- Image File Execution Options: WLP takes Debugger values only
    if "image_file_execution_options" in res:
        dbg = {o["registry"]["key_path"].rsplit("\\", 1)[-1].lower(): o for o in ev["autostart_entry"]
               if o["registry"]["parsed"]["location"] == "image_file_execution_options"}
        for e in ok_list(res["image_file_execution_options"]):
            n = (e.get("name") or "").lower()
            has = any(k.lower() == "debugger" for k in e)
            if has:
                note("ifeo_debugger_equal" if n in dbg else "ifeo_debugger_only_in_regipy", None if n in dbg else [rel, n])
            else:
                note("ifeo_regipy_entry_without_debugger")

    # ---------------- services: one regipy entry per subkey of Services
    if isinstance(res.get("services"), dict) and "error" not in res["services"]:
        w = {norm_key(o["registry"]["key_path"]): o for o in ev["service"]}
        for cs_path, rec in res["services"].items():
            for s in rec.get("services", []):
                kp = norm_key(cs_path + "\\" + s["name"])
                o = w.pop(kp, None)
                if o is None:
                    have = keys.get(kp)
                    if have is not None and not {"type", "start"} <= have[1]:
                        note("service_regipy_subkey_without_type_and_start")
                    elif have is None and norm_key(cs_path) in unreadable:
                        # regipy read a subkey from a cell WLP refused; WLP
                        # reports the parent's unreadable subkeys as an error
                        note("service_only_in_regipy_subkey_wlp_reports_unreadable", [rel, kp[:60]])
                    else:
                        note("service_only_in_regipy", [rel, kp])
                elif same_time(ticks_of(o["registry"]["key_last_write"]), us_of(s.get("last_modified"))):
                    note("service_equal")
                else:
                    note("service_equal_but:time", [rel, kp, s.get("last_modified")])
        for kp in w:
            note("service_only_in_wlp", [rel, kp])

    # ---------------- USB devices
    for plug, bus in (("usbstor_plugin", "usbstor"), ("usb_devices", "usb")):
        if plug not in res:
            continue
        w = {}
        for o in ev["usb_device"]:
            if o["registry"]["parsed"].get("bus") == bus:
                w.setdefault(norm_key(o["registry"]["key_path"]), o)
        for e in ok_list(res[plug]):
            kp = norm_key(e.get("key_path"))
            o = w.pop(kp, None)
            if o is None:
                note("usb_only_in_regipy:" + bus, [rel, kp])
                continue
            p = o["registry"]["parsed"]
            diffs = []
            if not same_time(ticks_of(o["registry"]["key_last_write"]), us_of(e.get("last_write"))):
                diffs.append("last_write")
            if bus == "usbstor":
                for ours, theirs in (("install_date", "last_installed"), ("first_install_date", "first_installed"),
                                     ("last_arrival_date", "last_connected"), ("last_removal_date", "last_removed")):
                    if not same_time(ticks_of(p.get(ours)), us_of(e.get(theirs))):
                        layouts = {v.get("layout") for v in (p.get("properties") or {}).values()}
                        if e.get(theirs) is None and layouts == {"win7_type_data"}:
                            # regipy reads the 4 digit subkey's default value
                            # (Windows 8 and later) and not the Windows 7
                            # 8 digit subkey with Type and Data values
                            diffs.append(theirs + "_regipy_reads_win8_layout_only")
                        else:
                            diffs.append(theirs)
            note("usb_equal:" + bus if not diffs else "usb_equal_but:%s:%s" % (bus, "+".join(diffs)),
                 None if not diffs else [rel, kp, {d: e.get(d) for d in diffs}])
        for kp in w:
            note("usb_only_in_wlp:" + bus, [rel, kp])


def cat_n(note, c, n):
    for _ in range(n):
        note(c)


if __name__ == "__main__":
    sys.exit(main())
