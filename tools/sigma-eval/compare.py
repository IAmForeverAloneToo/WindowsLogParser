"""Compare WLP's Sigma hits with a reference tool's, rule by rule (test tooling only).

usage:
  python -I compare.py zircolite <wlp-out> <sysmon-run.json> <audit-run.json> <expected.json>
  python -I compare.py chainsaw  <wlp-out> <chainsaw.jsonl> <expected.json>
  python -I compare.py hayabusa  <wlp-out> <hayabusa.jsonl> <expected.json>

A hit is keyed by (rule id, EVTX file name, EventRecordID) and counted with its
multiplicity, so an EVTX file present twice in the sample tree counts twice on
both sides. Every rule where the two tools differ must be listed in the
expected file under the tool's name, with the exact number of hits only WLP
reported and only the reference reported, and a reason; a difference that is
not listed, a listed difference that did not happen, or a count that moved
is a failure (exit status 1). The reasons are documented in docs/sigma.md.

zircolite: Zircolite runs pySigma with one pipeline set per run, so it runs
twice: with the sysmon and windows-logsources pipelines, and with the
windows-audit and windows-logsources pipelines. The windows-audit pipeline maps
only the process_creation and process_termination categories to Security
events 4688 and 4689 and leaves every other category with no log source
condition (such a rule would match every event), so the audit run is used for
those two categories only. Where both runs report a key, the larger count is
taken.

hayabusa: Hayabusa's correlation (count) alerts are not about one record; they
are listed by rule under "aggregation_alerts" and must match too.
"""
import collections
import json
import os
import sys

AUDIT_CATEGORIES = {"process_creation", "process_termination"}


def wlp_hits(out):
    rules = {}
    with open(os.path.join(out, "sigma", "rules.jsonl"), encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("id"):
                rules[r["id"]] = r
    hits = collections.Counter()
    with open(os.path.join(out, "sigma", "hits.jsonl"), encoding="utf-8") as f:
        for line in f:
            h = json.loads(line)
            name = h["source"]["relative_path"].replace("\\", "/").rsplit("/", 1)[-1]
            hits[(h["rule"]["id"], name, str(h["summary"]["event_record_id"]))] += 1
    return rules, hits


def zircolite(sysmon_json, audit_json, rules):
    ref = collections.Counter()
    titles = {}
    for i, path in enumerate((sysmon_json, audit_json)):
        with open(path, encoding="utf-8") as f:
            runs = json.load(f)
        c = collections.Counter()
        for det in runs:
            cat = ((rules.get(det["id"]) or {}).get("logsource") or {}).get("category")
            if i == 1 and cat not in AUDIT_CATEGORIES:
                continue
            titles[det["id"]] = det["title"]
            for m in det["matches"]:
                c[(det["id"], m["OriginalLogfile"], str(m["EventRecordID"]))] += 1
        for k, v in c.items():
            ref[k] = max(ref[k], v)
    return ref, titles, {}


def chainsaw(path):
    ref = collections.Counter()
    titles = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            if d.get("kind") != "individual":
                raise SystemExit(f"unexpected Chainsaw detection kind {d.get('kind')!r}")
            titles[d["id"]] = d["name"]
            name = d["document"]["path"].replace("\\", "/").rsplit("/", 1)[-1]
            rec = d["document"]["data"]["Event"]["System"]["EventRecordID"]
            ref[(d["id"], name, str(rec))] += 1
    return ref, titles, {}


def hayabusa(path):
    ref = collections.Counter()
    titles = {}
    agg = collections.Counter()
    with open(path, encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            titles[d["RuleID"]] = d["RuleTitle"]
            if "RecordID" not in d:
                agg[d["RuleID"]] += 1
                continue
            name = d["EvtxFile"].replace("\\", "/").rsplit("/", 1)[-1]
            ref[(d["RuleID"], name, str(d["RecordID"]))] += 1
    return ref, titles, dict(agg)


def main():
    tool = sys.argv[1]
    out = sys.argv[2]
    rules, wlp = wlp_hits(out)
    if tool == "zircolite":
        ref, titles, agg = zircolite(sys.argv[3], sys.argv[4], rules)
        expected_path = sys.argv[5]
    elif tool == "chainsaw":
        ref, titles, agg = chainsaw(sys.argv[3])
        expected_path = sys.argv[4]
    elif tool == "hayabusa":
        ref, titles, agg = hayabusa(sys.argv[3])
        expected_path = sys.argv[4]
    else:
        raise SystemExit(f"unknown tool {tool!r}")
    with open(expected_path, encoding="utf-8") as f:
        expected = json.load(f)[tool]
    only_w, only_r, both = wlp - ref, ref - wlp, wlp & ref
    per_rule = collections.defaultdict(lambda: [0, 0])
    for k, v in only_w.items():
        per_rule[k[0]][0] += v
    for k, v in only_r.items():
        per_rule[k[0]][1] += v
    print(
        f"{tool}: WLP {sum(wlp.values())} hit(s), {tool} {sum(ref.values())}, "
        f"common {sum(both.values())}, only WLP {sum(only_w.values())}, only {tool} {sum(only_r.values())}"
    )
    bad = []
    exp = expected.get("differences", {})
    for rid in sorted(set(per_rule) | set(exp)):
        got = per_rule.get(rid, [0, 0])
        e = exp.get(rid)
        title = (rules.get(rid) or {}).get("title") or titles.get(rid) or ""
        line = f"  {rid} only WLP {got[0]}, only {tool} {got[1]}: {title}"
        if e is None:
            bad.append(f"unexpected difference:{line}")
            for k in sorted(only_w):
                if k[0] == rid:
                    bad.append(f"    only WLP {k[1]} record {k[2]}")
            for k in sorted(only_r):
                if k[0] == rid:
                    bad.append(f"    only {tool} {k[1]} record {k[2]}")
        elif [e["only_wlp"], e["only_reference"]] != got:
            bad.append(f"difference moved (expected {e['only_wlp']}/{e['only_reference']}):{line}")
        else:
            print(f"expected:{line}\n    because {e['reason']}")
    exp_agg = expected.get("aggregation_alerts", {})
    for rid in sorted(set(agg) | set(exp_agg)):
        got = agg.get(rid, 0)
        e = exp_agg.get(rid, {}).get("alerts", 0)
        disp = (rules.get(rid) or {}).get("disposition")
        if got != e:
            bad.append(f"aggregation alerts for {rid}: {got}, expected {e} ({titles.get(rid, '')})")
        elif disp != "unsupported":
            bad.append(f"aggregation rule {rid} is {disp} in WLP, expected unsupported")
        else:
            print(f"expected: {rid} {got} {tool} aggregation alert(s); WLP reports the rule unsupported: {titles.get(rid, '')}")
    for b in bad:
        print(b)
    if bad:
        print(f"{tool}: {len([b for b in bad if not b.startswith('    ')])} unexplained difference(s)")
        return 1
    print(f"{tool}: every difference is the expected one")
    return 0


if __name__ == "__main__":
    sys.exit(main())
