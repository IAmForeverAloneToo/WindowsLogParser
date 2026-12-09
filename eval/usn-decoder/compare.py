#!/usr/bin/env python3
"""compare.py A.jsonl B.jsonl: compare two dumps in the eval schema, keyed by
offset. Prints every record only one side has and every differing field."""
import json, sys

FIELDS = ["version", "usn", "filetime", "file", "parent", "reasons", "source_info",
          "security_id", "attributes", "name"]

def load(p):
    recs, probs = {}, []
    for line in open(p, encoding="utf-8"):
        v = json.loads(line)
        if v.get("kind", "record") == "problem":
            probs.append(v)
        else:
            recs[v["offset"]] = v
    return recs, probs

a, pa = load(sys.argv[1]); b, pb = load(sys.argv[2])
only_a = sorted(set(a) - set(b)); only_b = sorted(set(b) - set(a))
diff = 0
for o in sorted(set(a) & set(b)):
    for f in FIELDS:
        if f in a[o] and f in b[o] and a[o][f] != b[o][f]:
            diff += 1
            if diff <= 20:
                print(f"offset {o} {f}: {a[o][f]!r} != {b[o][f]!r}")
print(f"matched={len(set(a)&set(b))} field_diffs={diff} only_A={len(only_a)} only_B={len(only_b)} problems_A={len(pa)} problems_B={len(pb)}")
for o in only_a[:10]: print("only A", o, a[o].get("version"), a[o].get("name"), a[o].get("usn"))
for o in only_b[:10]: print("only B", o, b[o].get("version"), b[o].get("name"))
for p in (pa + pb)[:10]: print("problem", p)
