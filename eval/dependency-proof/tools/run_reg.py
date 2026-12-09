#!/usr/bin/env python3
"""Run go (regparser), rust (notatin) and yarp reference dumpers over registry
cases and compare canonical trees. usage: run_reg.py <scratch> [case-filter]"""
import sys, os, json, subprocess, collections
S = sys.argv[1]; Y = os.path.join(S, "src/msuhanov_yarp/hives_for_tests"); P = os.path.join(S, "pubreg")
GO = os.path.join(S, "harness/go-reg/goreg"); RS = os.path.join(S, "harness/rs-reg/target/release/rsreg")
PY = [os.path.join(S, "venv/bin/python"), "-I", os.path.join(S, "harness/ref/yarp_dump.py")]
def y(*p): return os.path.join(Y, *p)
CASES = [
 ("NewDirtyHive1+logs", [y("NewDirtyHive1/NewDirtyHive"), y("NewDirtyHive1/NewDirtyHive.LOG1"), y("NewDirtyHive1/NewDirtyHive.LOG2")], y("NewDirtyHive1/RecoveredHive_Windows10")),
 ("NewDirtyHive2+logs", [y("NewDirtyHive2/NewDirtyHive"), y("NewDirtyHive2/NewDirtyHive.LOG1"), y("NewDirtyHive2/NewDirtyHive.LOG2")], None),
 ("OldDirtyHive+log", [y("OldDirtyHive/OldDirtyHive"), y("OldDirtyHive/OldDirtyHive.LOG1"), y("OldDirtyHive/OldDirtyHive.LOG2")], y("OldDirtyHive/RecoveredHive_Windows7")),
 ("BadBaseBlockHive+log", [y("BadBaseBlockHive/BadBaseBlockHive"), y("BadBaseBlockHive/BadBaseBlockHive.LOG1"), y("BadBaseBlockHive/BadBaseBlockHive.LOG2")], None),
 ("BadLogHive1", [y("BadLogHive1/BadLogHive"), y("BadLogHive1/BadLogHive.LOG1"), y("BadLogHive1/BadLogHive.LOG2")], None),
 ("BadLogHive2", [y("BadLogHive2/BadLogHive"), y("BadLogHive2/BadLogHive.LOG1"), y("BadLogHive2/BadLogHive.LOG2")], None),
 ("BadLogHive3", [y("BadLogHive3/BadLogHive"), y("BadLogHive3/BadLogHive.LOG1"), y("BadLogHive3/BadLogHive.LOG2")], None),
 ("regipy transactions_NTUSER+logs", [os.path.join(P, f) for f in ("regipy_transactions_NTUSER.DAT", "regipy_transactions_ntuser.dat.log1", "regipy_transactions_ntuser.dat.log2")], None),
 ("regipy SYSTEM_B+logs", [os.path.join(P, f) for f in ("regipy_SYSTEM_B", "regipy_SYSTEM_B.LOG1", "regipy_SYSTEM_B.LOG2")], None),
 ("regipy UsrClass+logs", [os.path.join(P, f) for f in ("regipy_UsrClass.dat", "regipy_UsrClass.dat.LOG1", "regipy_UsrClass.dat.LOG2")], None),
 ("notatin system+logs", [os.path.join(P, f) for f in ("notatin_system", "notatin_system.log1", "notatin_system.log2")], None),
] + [(n + " (no logs)", [y(n)], None) for n in (
 "UnicodeHive", "ExtendedASCIIHive", "BigDataHive", "ManySubkeysHive", "MultiSzHive", "StringValuesHive", "EmptyHive",
 "CompHive", "DuplicateSubkeysHive", "ValuesOrderHive", "UpcaseHive", "NewFlagsHive", "SlackHive", "EffectiveSizeHive",
 "BogusKeyNamesHive", "WrongOrderHive", "InvalidParentHive", "TruncatedHive", "TruncatedHiveBin", "TruncatedNameHive",
 "GarbageHive", "BadListHive", "BadSubkeyHive", "TruncatedDirtyHive")] + [
 ("regipy corrupted_system_hive (no logs)", [os.path.join(P, "regipy_corrupted_system_hive")], None),
 ("regipy NTUSER.DAT (no logs)", [os.path.join(P, "regipy_NTUSER.DAT")], None)]
flt = sys.argv[2] if len(sys.argv) > 2 else ""
def run(cmd, files):
    env = dict(os.environ, TMPDIR=os.path.join(S, "tmp"))
    try:
        cp = subprocess.run(cmd + files, capture_output=True, text=True, errors="replace", timeout=300, env=env)
    except subprocess.TimeoutExpired:
        return {"meta": {"timeout": True}}, {}
    lines = cp.stdout.splitlines()
    meta = {"no_output": True}; stray = []
    rest = []
    for l in lines:
        try: o = json.loads(l)
        except Exception: stray.append(l[:150]); continue
        if isinstance(o, dict) and "meta" in o: meta = o["meta"]
        elif isinstance(o, dict) and "path" in o: rest.append(o)
        else: stray.append(l[:150])
    if stray: meta["stray_stdout"] = stray[:3]
    meta["rc"] = cp.returncode
    if cp.stderr.strip(): meta["stderr"] = cp.stderr.strip()[-200:]
    keys = {}
    for k in rest:
        keys[k["path"].lower()] = k
    return meta, keys
def vnorm(vs): return sorted((v["name"], v.get("type"), v.get("size"), v.get("data"), v.get("error")) for v in vs)
def cmp(a, b):
    d = collections.Counter(); ex = {}
    for p in set(a) | set(b):
        if p not in a: d["missing"] += 1; ex.setdefault("missing", p); continue
        if p not in b: d["extra"] += 1; ex.setdefault("extra", p); continue
        if a[p]["lw"] != b[p]["lw"]: d["lw"] += 1; ex.setdefault("lw", (p, a[p]["lw"], b[p]["lw"]))
        if vnorm(a[p]["values"]) != vnorm(b[p]["values"]):
            d["values"] += 1
            ex.setdefault("values", (p, [x for x in vnorm(a[p]["values"]) if x not in vnorm(b[p]["values"])][:2], [x for x in vnorm(b[p]["values"]) if x not in vnorm(a[p]["values"])][:2]))
    return dict(d), ex
results = []
for name, files, truth in CASES:
    if flt and flt not in name: continue
    if not all(os.path.exists(f) for f in files): print(name, "MISSING INPUT"); continue
    ref_m, ref = run(PY, files)
    line = {"case": name, "ref": {k: ref_m.get(k) for k in ("keys", "values", "recovered", "recovery_error", "fatal", "dirty_before") if ref_m.get(k) is not None}}
    if truth:
        tm, tk = run(PY, [truth]); line["ref_vs_windows_recovered"] = cmp(ref, tk)[0] or "identical"
        line["truth_keys"] = tm.get("keys")
    for lab, cmd in (("go", [GO]), ("rs", [RS])):
        m, k = run(cmd, files)
        info = {kk: m.get(kk) for kk in ("keys", "values", "recovered", "recovery_error", "fatal", "panic", "timeout", "rc", "guard_hits", "stray_stdout", "no_output") if m.get(kk) not in (None, 0) or kk == "keys"}
        if m.get("stderr"): info["stderr"] = m["stderr"][-120:]
        if lab == "rs" and m.get("parse_logs") and ("Warning" in m["parse_logs"] or "Error" in m["parse_logs"]):
            info["notatin_logs"] = m["parse_logs"][:220]
        d, ex = cmp(k, ref)
        info["vs_ref"] = d or "identical"
        if d: info["examples"] = {a: str(b)[:200] for a, b in ex.items()}
        if truth:
            info["vs_windows_recovered"] = cmp(k, tk)[0] or "identical"
        line[lab] = info
    print(json.dumps(line, ensure_ascii=False)); sys.stdout.flush()
