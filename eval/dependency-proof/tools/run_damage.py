#!/usr/bin/env python3
"""Run go and rust MFT harnesses over damaged variants; check exit, hang, panic,
and that records outside the damaged set equal the clean baseline.
usage: run_damage.py <damage_dir> <go_bin> <rs_bin> <clean.go.jsonl> <clean.rs.jsonl>"""
import sys, os, json, subprocess, resource
d, gob, rsb, cg, cr = sys.argv[1:6]
man = json.load(open(os.path.join(d, "damage.json")))
def load(s): return {r["entry"]: r for r in map(json.loads, s.splitlines())}
base = {"go": load(open(cg).read()), "rs": load(open(cr).read())}
for name, touched in man.items():
    p = os.path.join(d, name + ".MFT")
    for lab, b in (("go", gob), ("rs", rsb)):
        try:
            cp = subprocess.run([b, p], capture_output=True, text=True, timeout=60)
            rc, out, err = cp.returncode, cp.stdout, cp.stderr
        except subprocess.TimeoutExpired:
            print("%-22s %s TIMEOUT(60s)" % (name, lab)); continue
        try: recs = load(out)
        except Exception as e: recs = {}; err += " [unparseable output %s]" % e
        errs = sum("error" in r for r in recs.values())
        panics = sum("panic" in r.get("error", "") for r in recs.values())
        changed_outside = []
        if touched is not None:
            for e, r in recs.items():
                if e not in touched and base[lab].get(e) != r:
                    changed_outside.append(e)
        crash = "panic" in err or "RUST_BACKTRACE" in err or rc not in (0, 1)
        print("%-22s %s rc=%d records=%d error_records=%d panics_caught=%d crash=%s changed_outside_damage=%s stderr=%s" % (
            name, lab, rc, len(recs), errs, panics, crash, changed_outside[:8] if touched is not None else "n/a",
            err.strip().splitlines()[-1][:120] if err.strip() else ""))
