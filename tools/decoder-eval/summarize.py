"""Summarise compare.py outputs into a Markdown table (test tooling only).
usage: python -I summarize.py <dir-with-*.cmp.<label>.json> <label>..."""
import collections
import glob
import json
import os
import sys

d = sys.argv[1]
for label in sys.argv[2:]:
    tot = collections.Counter()
    print("\n### %s\n" % label)
    print("| sample | ref recs | ref errs | cand recs | cand errs | matched | unmatched ref | unmatched cand | differences (non-equivalent) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---|")
    for p in sorted(glob.glob(os.path.join(d, "*.cmp.%s.json" % label))):
        o = json.load(open(p))
        name = os.path.basename(p).split(".cmp.")[0]
        real = {k: v for k, v in o["diff_counts"].items() if ":equiv:" not in k}
        for k, v in o["diff_counts"].items():
            tot[k] += v
        tot["ref_records"] += o["ref_records"]; tot["matched"] += o["matched"]
        tot["cand_records"] += o["cand_records"]
        tot["unmatched_ref"] += len(o["unmatched_ref"]); tot["unmatched_cand"] += len(o["unmatched_cand"])
        print("| %s | %d | %d | %d | %d | %d | %d | %d | %s |" % (
            name, o["ref_records"], len(o["ref_errors"]), o["cand_records"], o["cand_error_count"],
            o["matched"], len(o["unmatched_ref"]), len(o["unmatched_cand"]),
            ", ".join("%s=%d" % kv for kv in sorted(real.items())) or "none"))
    print("\nTotals: " + ", ".join("%s=%d" % kv for kv in sorted(tot.items())))
