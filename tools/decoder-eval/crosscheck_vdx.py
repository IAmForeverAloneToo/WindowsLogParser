"""Second-opinion check for records python-evtx could not decode.

Test tooling only. usage:
  python -I crosscheck_vdx.py <fixture-comparison-dir-unused> <wlp-timeline.jsonl> <samples-dir> <vdxdump-binary> <rel-path>...

For each listed sample, every WLP event whose record number python-evtx did not
produce is compared with Velocidex/evtx's output for the same record number:
event ID, provider, channel, computer and TimeCreated (Velocidex keeps times
as float seconds, so they are compared to within 2 microseconds).
"""
import collections
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare  # noqa: E402


def main():
    _, tl, samples, vdx = sys.argv[1:5]
    rels = sys.argv[5:]
    out = {}
    for rel in rels:
        ref_ids = None
        refp = os.path.join(sys.argv[1], rel.replace("/", "__") + ".ref.jsonl")
        if os.path.exists(refp):
            ref_ids = collections.Counter(json.loads(l)["record_id"] for l in open(refp, encoding="utf-8") if '"leaves"' in l)
        wlp, _ = compare.read_wlp(tl, rel)
        un = []
        for r in wlp:
            if ref_ids is not None and ref_ids.get(r["record_id"], 0) > 0:
                ref_ids[r["record_id"]] -= 1
                continue
            un.append(r)
        p = subprocess.run([vdx, os.path.join(samples, *rel.split("/"))], capture_output=True, text=True, check=True)
        tmp = os.path.join(sys.argv[1], "_vdx.jsonl")
        open(tmp, "w", encoding="utf-8").write(p.stdout)
        vrecs, verrs = compare.read_velocidex(tmp)
        by = collections.defaultdict(collections.deque)
        for v in vrecs:
            by[v["record_id"]].append(v)
        res = collections.Counter()
        ex = []
        for r in un:
            q = by.get(r["record_id"])
            if not q:
                res["no velocidex record"] += 1
                ex.append(r["record_id"])
                continue
            v = q.popleft()
            same = all(compare.classify(r[k], v[k]) in ("exact", "equiv:empty-vs-absent") for k in ("event_id", "provider", "channel", "computer"))
            t_ok = (r["time"] is None and v["time"] is None) or (r["time"] and v["time"] and abs(r["time"][0] - v["time"][0]) <= 20)
            if r["time"] is None and v["time"] and v["time"][0] == 116444736000000000 - 116444736000000000:
                t_ok = True
            res["agree" if same and t_ok else "disagree"] += 1
            if not (same and t_ok) and len(ex) < 5:
                ex.append({"wlp": {k: r[k] for k in ("record_id", "event_id", "provider", "channel", "computer", "time")},
                           "vdx": {k: v[k] for k in ("record_id", "event_id", "provider", "channel", "computer", "time")}})
        out[rel] = {"wlp_records_without_python_reference": len(un), **res, "examples": ex}
        os.remove(tmp)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
