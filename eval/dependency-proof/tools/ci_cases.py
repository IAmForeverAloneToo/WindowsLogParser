#!/usr/bin/env python3
"""Run the CI cases with the given harness binaries and compare data digests
with expected/digests.txt (produced on Linux). Exit 1 on any mismatch, missing
output or nonzero harness exit.
usage: ci_cases.py <samples> <go-mft> <rs-mft> <go-reg> <rs-reg> [--write-expected]"""
import sys, os, subprocess, tempfile
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
S = sys.argv[1]
gm, rm, gr, rr = (os.path.abspath(x) for x in sys.argv[2:6])
write = "--write-expected" in sys.argv
synth = os.path.join(here, "..", "samples", "synthetic", "synth.MFT")
def s(n): return os.path.join(S, n)
CASES = [
 ("mft synth", [synth]), ("mft omer-MFT", [s("omer-MFT")]), ("mft ntfs1-gen2", [s("omer-ntfs1-gen2.MFT")]),
 ("mft win11-system", [s("bart-win11-system.MFT")]),
 ("reg NewDirtyHive1+logs", [s("NewDirtyHive"), s("NewDirtyHive.LOG1"), s("NewDirtyHive.LOG2")]),
 ("reg RecoveredHive_Windows10", [s("RecoveredHive_Windows10")]),
 ("reg UnicodeHive", [s("UnicodeHive")]), ("reg MultiSzHive", [s("MultiSzHive")]), ("reg BigDataHive", [s("BigDataHive")]),
 ("reg regipy-tx-NTUSER+logs", [s("tx_NTUSER.DAT"), s("tx_NTUSER.DAT.LOG1"), s("tx_NTUSER.DAT.LOG2")]),
]
exp_path = os.path.join(here, "..", "expected", "digests.txt")
expected = {}
if not write:
    for l in open(exp_path, encoding="utf-8"):
        k, v = l.rstrip("\n").split("\t", 1); expected[k] = v
lines, fails = [], 0
for name, files in CASES:
    kind = name.split()[0]
    for lab, b in (("go", gm if kind == "mft" else gr), ("rs", rm if kind == "mft" else rr)):
        key = "%s | %s" % (name, lab)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".jsonl") as t:
            cp = subprocess.run([b] + files, stdout=t, stderr=subprocess.PIPE)
        d = subprocess.run([sys.executable, "-I", os.path.join(here, "digest.py"), t.name], capture_output=True, text=True).stdout.strip()
        os.unlink(t.name)
        status = "ok"
        if cp.returncode != 0:
            status = "EXIT %d: %s" % (cp.returncode, cp.stderr.decode(errors="replace")[-200:]); fails += 1
        elif not write and expected.get(key) != d:
            status = "DIGEST MISMATCH (expected %s)" % expected.get(key); fails += 1
        print("%-45s %s %s" % (key, d, status))
        lines.append("%s\t%s" % (key, d))
if write:
    open(exp_path, "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
print("FAILED: %d" % fails if fails else "all %d digests match" % len(lines))
sys.exit(1 if fails else 0)
