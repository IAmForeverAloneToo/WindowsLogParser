"""Compare WLP's SRUM events with Eric Zimmerman's SrumECmd (test tooling
only; SrumECmd is a reference, never run or linked by WLP). SrumECmd reads
the database with Windows' own ESE (esent.dll), so this runs on Windows.

usage:
  python -I tools/srum-eval/srumecmd_compare.py plan <wlp out dir>
      one line per database WLP read as SRUM: index, its path and the SOFTWARE
      hive WLP paired with it (empty when none), tab-separated
  python -I tools/srum-eval/srumecmd_compare.py compare <wlp out dir> <csv root>
      [--expect expected.json] [--observed observed.json]
      <csv root>/<index>/ holds SrumECmd's CSVs for database <index> of the plan,
      written with --dt "yyyy-MM-dd HH:mm:ss.fffffff"

Every SrumECmd row is joined to the WLP event of the same database, table and
AutoIncId (SrumECmd's Id); every WLP event of a table SrumECmd writes is
joined to one row. For each pair every column is compared with the value WLP
wrote; each difference is counted under a named category (with --expect the
counts must equal the recorded ones, and any unexplained difference fails).
"""
import collections
import csv
import glob
import json
import os
import sys

# CSV name -> (WLP kind, {CSV time column: WLP event of that FILETIME})
CSVS = {
    "NetworkUsages": ("network_usage", {}),
    "AppResourceUseInfo": ("app_resource_usage", {}),
    "NetworkConnections": ("network_connectivity", {"ConnectStartTime": "ConnectStartTime"}),
    "PushNotifications": ("push_notification", {}),
    "EnergyUsage": (None, {"EventTimestamp": "EventTimestamp"}),
    "AppTimelineProvider": ("app_timeline", {"EndTime": "EndTime"}),
    "vfuprov": ("vfu", {"StartTime": "StartTime", "EndTime": "EndTime"}),
    "ProcessorTime": ("{DC3D3B50-BB90-5066-FA4E-A5F90DD8B677}", {}),
    "SizeInBytes": ("{841A7317-3805-518B-C2EA-AD224CB4AF84}", {}),
    "TotalUsed": ("{17F4D97B-F26A-5E79-3A82-90040A47D13D}", {}),
    "NetworkBytes": ("{EEE2F477-0659-5C47-EF03-6D6BEFD441B3}", {}),
}
ALIAS = {"BytesReceived": "BytesRecvd", "DurationMs": "DurationMS", "PsmForegroundS": "PSMForegroundS"}
# SrumData's InterfaceType names (from Microsoft's ipifcons.h) of the values in the samples
IFTYPE = {"IF_TYPE_ETHERNET_CSMACD": 6, "IF_TYPE_IEEE80211": 71, "IF_TYPE_TUNNEL": 131,
          "IF_TYPE_SOFTWARE_LOOPBACK": 24, "IF_TYPE_PPP": 23, "IF_TYPE_OTHER": 1}
WLP_ONLY_KINDS = {"tagged_energy", "energy_estimation"}


def plan(out):
    m = json.load(open(os.path.join(out, "manifest.json")))
    # Lines end in "\n", not Windows' "\r\n": the CI loop reads this with
    # bash, which would keep the "\r" in the last field (the SOFTWARE path).
    sys.stdout.reconfigure(newline="\n")
    n = 0
    for f in m["files"]:
        if f.get("artifact") != "srum":
            continue
        sw = f["details"]["srum"]["software_hive"].get("relative_path") or ""
        print(f"{n}\t{f['relative_path']}\t{sw}")
        n += 1


def text_time(v):
    """WLP's UTC text as SrumECmd's --dt format."""
    return v[:-1].replace("T", " ") if v else None


def exe_info(app):
    """SrumData's AppInfo: '!!name!yyyy/MM/dd:HH:mm:ss!x!description' split."""
    if app is None:
        return ("", "", "")
    if not app.startswith("!!"):
        return (app, "", "")
    segs = app[2:].split("!")
    if len(segs) < 4:
        return (app, "", "")
    name = segs[0] or "!"
    for s in segs[1:len(segs) - 3]:
        name += "!" if s == "" else "!" + s
    ts = segs[-3]
    stamp = ""
    try:
        d, t = ts.split(":", 1)
        y, mo, da = d.split("/")
        h, mi, se = t.split(":")
        if len(y) == 4 and len(mo) == 2 and len(da) == 2 and all(len(x) == 2 for x in (h, mi, se)):
            stamp = f"{mo}/{da}/{y} {h}:{mi}:{se} +00:00"
    except ValueError:
        pass
    return (name, segs[-1], stamp)


def span_c(ticks):
    """.NET TimeSpan.ToString("c")."""
    neg = ticks < 0
    t = abs(ticks)
    days, rem = divmod(t, 864000000000)
    h, rem = divmod(rem, 36000000000)
    m, rem = divmod(rem, 600000000)
    s, f = divmod(rem, 10000000)
    out = ("-" if neg else "") + (f"{days}." if days else "") + f"{h:02}:{m:02}:{s:02}"
    return out + (f".{f:07}" if f else "")


def energy_ids(mine, tables):
    """SrumData's GetEnergyUsages merges the long-term table and the energy
    usage table into one dictionary keyed by AutoIncId, long-term rows first;
    an energy usage row whose AutoIncId the long-term table already has gets
    `Id += lastSeen`, lastSeen being the last long-term Id advanced past every
    Id in use. Returns SrumECmd's Id -> AutoIncId for the energy usage rows."""
    def ids(kind):
        t = tables.get(kind)
        rows = sorted((e["locator"]["row"], k[1]) for k, e in mine.items() if k[0] == t and k[2] == "recorded")
        return [i for _, i in rows]
    used = set()
    last = 0
    for i in ids("energy_usage_long_term"):
        used.add(i)
        last = i
    out = {}
    for i in ids("energy_usage"):
        n = i
        if n in used:
            while last in used:
                last += 1
            n = i + last
        out[n] = i
        used.add(n)
    return out


def compare(out, root, expect, observed):
    m = json.load(open(os.path.join(out, "manifest.json")))
    dbs = [f for f in m["files"] if f.get("artifact") == "srum"]
    ev = collections.defaultdict(dict)  # rel -> (table, auto_inc_id, event) -> event
    for line in open(os.path.join(out, "timeline.jsonl"), encoding="utf-8"):
        v = json.loads(line)
        if v["source"]["artifact"] == "srum":
            s = v["srum"]
            ev[v["source"]["relative_path"]][(s["table"], s["auto_inc_id"], s["event"])] = v
    cats = collections.Counter()
    problems = []
    for n, f in enumerate(dbs):
        rel = f["relative_path"]
        mine = ev[rel]
        # SrumECmd reads a copy with the ESE logs beside it replayed, or
        # repaired with esentutl /p when it stays dirty; WLP reads the database
        # as collected. Differences on a dirty database are counted apart and
        # pinned by count, not reported as problems.
        dirty = f["details"]["srum"]["ese"]["state"] != "CleanShutdown"
        DIRTY = "dirty database (SrumECmd replays its logs or repairs a copy; WLP reads it as collected): "
        joined = set()
        tables = {t["kind"] if t["kind"] != "other_provider" else t["name"]: t["name"]
                  for t in f["details"]["srum"]["tables"] if t.get("timelined")}
        energy_id = energy_ids(mine, tables)
        for name, (kind, times) in CSVS.items():
            paths = glob.glob(os.path.join(root, str(n), f"*_SrumECmd_{name}_Output.csv"))
            if not paths:
                cats[f"{name}: no CSV (SrumECmd writes the Server 2022 tables only when they have rows)"] += 1
                continue
            rows = list(csv.DictReader(open(paths[0], encoding="utf-8-sig", newline="")))
            for r in rows:
                rid = int(r["Id"])
                if kind is None:
                    lt = r["IsLt"] == "True"
                    k = "energy_usage_long_term" if lt else "energy_usage"
                    if not lt and energy_id.get(rid, rid) != rid:
                        cats["EnergyUsage: Id renumbered by SrumECmd (the long-term table has the same AutoIncId)"] += 1
                        rid = energy_id[rid]
                else:
                    k = kind
                table = tables.get(k)
                key = (table, rid, "recorded")
                e = mine.get(key)
                if e is None:
                    if dirty:
                        cats[DIRTY + f"{name}: SrumECmd only"] += 1
                    else:
                        problems.append(f"{rel} {name}: SrumECmd row Id {r['Id']} has no WLP event")
                        cats[f"{name}: SrumECmd only"] += 1
                    continue
                joined.add(key)
                s = e["srum"]
                bad = []
                note = set()
                want_ts = text_time(e["time"]["value"]) or "0001-01-01 00:00:00.0000000"
                if r["Timestamp"] != want_ts:
                    bad.append(f"Timestamp {r['Timestamp']} vs {want_ts}")
                exe, desc, stamp = exe_info(s["app"])
                if (r["ExeInfo"], r["ExeInfoDescription"], r["ExeTimestamp"]) != (exe, desc, stamp):
                    bad.append(f"ExeInfo {r['ExeInfo']!r}/{r['ExeInfoDescription']!r}/{r['ExeTimestamp']!r} vs {exe!r}/{desc!r}/{stamp!r}")
                elif s["app"] and s["app"].startswith("!!") and exe != s["app"]:
                    note.add("ExeInfo: SrumECmd splits '!!name!time!x!description' entries, WLP keeps the text whole")
                if r["Sid"] != (s["user_sid"] or ""):
                    bad.append(f"Sid {r['Sid']!r} vs {s['user_sid']!r}")
                if r["UserName"] != (s["user_name"] or ""):
                    bad.append(f"UserName {r['UserName']!r} vs {s['user_name']!r}")
                if int(r["UserId"]) != s["user_id"] or int(r["AppId"]) != s["app_id"]:
                    bad.append("UserId/AppId")
                cols = {c.lower(): (c, v) for c, v in s["columns"].items()}
                for c, val in r.items():
                    if c in ("Id", "Timestamp", "ExeInfo", "ExeInfoDescription", "ExeTimestamp", "Sid", "UserName",
                             "UserId", "AppId", "IsLt"):
                        continue
                    if c == "SidType":
                        note.add("SidType: SrumECmd's classification of the SID; WLP writes the SID only")
                        continue
                    if c == "ProfileName":
                        if val:
                            bad.append(f"ProfileName {val!r}: WLP does not read WlanSvc profiles")
                        continue
                    if c == "InterfaceType":
                        num = IFTYPE.get(val, None)
                        if num is None:
                            try:
                                num = int(val)
                            except ValueError:
                                bad.append(f"InterfaceType {val!r} not in this tool's table")
                                continue
                        if num != s.get("interface_type"):
                            bad.append(f"InterfaceType {val} vs {s.get('interface_type')}")
                        continue
                    if c in times:
                        fe = mine.get((table, s["auto_inc_id"], times[c]))
                        raw = s["columns"].get(c)
                        if c not in s["columns"] and fe is None and val == "":
                            # The long-term energy table has no EventTimestamp; SrumData's
                            # GetEnergyUsages passes -1 for it, which EnergyUsage leaves null.
                            note.add(f"{c}: SrumECmd leaves it empty for a table that does not have it")
                        elif raw == 0 and fe is None and val == "1601-01-01 00:00:00.0000000":
                            note.add(f"{c} is 0: SrumECmd prints 1601-01-01, WLP writes no event")
                        elif fe is not None and val == text_time(fe["time"]["value"]):
                            pass
                        else:
                            bad.append(f"{c} {val} vs {raw}/{fe and fe['time']}")
                        continue
                    if c == "Duration":
                        st = mine.get((table, s["auto_inc_id"], "StartTime"))
                        en = mine.get((table, s["auto_inc_id"], "EndTime"))
                        a = s["columns"].get("StartTime") or 0
                        b = s["columns"].get("EndTime") or 0
                        if val != span_c(b - a):
                            bad.append(f"Duration {val} vs {span_c(b - a)}")
                        continue
                    w = cols.get(ALIAS.get(c, c).lower())
                    if w is None:
                        if val == "-1":
                            note.add(f"{c}: SrumECmd writes -1 for a column this table does not have")
                        else:
                            bad.append(f"{c} {val!r}: no such WLP column")
                        continue
                    wv = w[1]
                    want = "" if wv is None else ("True" if wv is True else "False" if wv is False else str(wv))
                    if val != want:
                        bad.append(f"{c} {val!r} vs {want!r}")
                for x in note:
                    cats[x] += 1
                if bad and dirty:
                    cats[DIRTY + f"{name}: value differs"] += 1
                elif bad:
                    cats[f"{name}: value differs"] += 1
                    problems.append(f"{rel} {name} Id {r['Id']}: " + "; ".join(bad))
                else:
                    cats[f"{name}: rows joined, every compared value equal"] += 1
        for key, e in mine.items():
            if key[2] != "recorded" or key in joined:
                continue
            kind = e["srum"]["kind"]
            if kind in WLP_ONLY_KINDS:
                cats[f"WLP only: {kind} (SrumECmd does not read this table)"] += 1
            elif dirty:
                cats[DIRTY + "WLP only: no SrumECmd row"] += 1
            else:
                cats["WLP only: no SrumECmd row"] += 1
                problems.append(f"{rel}: WLP event {key} has no SrumECmd row")
    result = dict(sorted(cats.items()))
    print(json.dumps(result, indent=1))
    if observed:
        json.dump(result, open(observed, "w"), indent=1)
    for p in problems[:80]:
        print("PROBLEM", p, file=sys.stderr)
    ok = True
    if expect:
        want = json.load(open(expect))
        if want.get("counts") != result:
            print(f"counts differ from {expect}", file=sys.stderr)
            ok = False
        explained = want.get("explained_problems", 0)
        if len(problems) != explained:
            print(f"{len(problems)} problems, {explained} explained in {expect}", file=sys.stderr)
            ok = False
    elif problems:
        ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    a = sys.argv
    if len(a) >= 3 and a[1] == "plan":
        plan(a[2])
        sys.exit(0)
    if len(a) >= 4 and a[1] == "compare":
        opt = lambda k: a[a.index(k) + 1] if k in a else None
        sys.exit(compare(a[2], a[3], opt("--expect"), opt("--observed")))
    print(__doc__, file=sys.stderr)
    sys.exit(2)
