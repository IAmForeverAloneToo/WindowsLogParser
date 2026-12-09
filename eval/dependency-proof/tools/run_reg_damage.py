#!/usr/bin/env python3
import sys, os, json, subprocess, collections
S, d = sys.argv[1], sys.argv[2]
man = json.load(open(os.path.join(d, "damage.json")))
B = {"go": os.path.join(S, "harness/go-reg/goreg"), "rs": os.path.join(S, "harness/rs-reg/target/release/rsreg"),
     "yarp": None}
agg = collections.defaultdict(collections.Counter)
for name, files in man.items():
    row = [name]
    for lab in ("go", "rs", "yarp"):
        cmd = ([os.path.join(S, "venv/bin/python"), "-I", os.path.join(S, "harness/ref/yarp_dump.py")] if lab == "yarp"
               else ["/usr/bin/time", "-f", "MAXRSS=%M", B[lab]]) + files
        try:
            cp = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=60,
                                env=dict(os.environ, TMPDIR=os.path.join(S, "tmp")))
        except subprocess.TimeoutExpired:
            row.append("%s:TIMEOUT" % lab); agg[lab]["timeout"] += 1; continue
        meta = {}
        for l in cp.stdout.splitlines():
            if l.startswith('{"meta"'): meta = json.loads(l)["meta"]; break
        rss = [l for l in cp.stderr.splitlines() if l.startswith("MAXRSS=")]
        crashed = cp.returncode not in (0,) and "panic" not in meta and "fatal" not in meta
        state = ("panic" if "panic" in meta or "panicked" in cp.stderr else "crash(rc=%d)" % cp.returncode if crashed
                 else "fatal" if "fatal" in meta else "recovery_error" if "recovery_error" in meta else "ok")
        agg[lab][state] += 1
        row.append("%s:%s keys=%s%s%s" % (lab, state, meta.get("keys"), " " + rss[0] if rss else "",
                   " guard=%d" % meta["guard_hits"] if meta.get("guard_hits") else ""))
    print(" | ".join(row))
print({k: dict(v) for k, v in agg.items()})
