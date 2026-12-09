#!/usr/bin/env python3
"""Digest the data records of a harness JSONL output (MFT entries or registry
keys), ignoring run metadata (temp paths, library log text).
usage: digest.py <output.jsonl>  -> prints "<sha256> <record count>"."""
import sys, json, hashlib
recs = []
with open(sys.argv[1], encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except ValueError:
            continue
        if isinstance(o, dict) and ("entry" in o or "path" in o) and "meta" not in o:
            recs.append(json.dumps(o, sort_keys=True, ensure_ascii=False, separators=(",", ":")))
h = hashlib.sha256("\n".join(recs).encode("utf-8")).hexdigest()
print(h, len(recs))
