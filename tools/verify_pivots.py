"""Independent check of WLP's analyst pivots (test tooling, not used by WLP).

usage:
  python -I tools/verify_pivots.py <output-dir> <rules.json>
  python -I tools/verify_pivots.py --cases <cases.jsonl> <rules.json>

Written separately from WLP's Rust code, from the rule semantics in
docs/pivots.md. With an output directory it:
  - checks that the rule file's SHA-256 is the one the manifest names;
  - re-evaluates every rule on every line of timeline.jsonl and rebuilds each
    pivot row (rule IDs, timeline line and its SHA-256, time, source, locator,
    summary, fields), then requires the pivot files to hold exactly those rows,
    in the same order;
  - recomputes every rule's match and candidate counts and the rows per
    source, and compares them with manifest.json;
  - checks each pivot file's line count, byte count and SHA-256 against the
    manifest's outputs.
With --cases it evaluates each synthetic case (a timeline event line with the
rule IDs it must match) and requires exactly those matches.
Prints a JSON summary; exit status 1 on any difference.
"""
import hashlib
import json
import os
import sys

PIVOTS = ["execution", "logon", "persistence", "lateral_movement", "powershell", "network"]
UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
FOLD = str.maketrans(UPPER, UPPER.lower())


def fold(s):
    """Fold ASCII letters only."""
    return s.translate(FOLD)


def scalar(x):
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, str):
        return x
    if isinstance(x, int):
        return str(x)
    return None


def pointer(doc, ptr):
    cur = doc
    for part in ptr.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def values(ev, field):
    if field.startswith("/"):
        x = pointer(ev, field)
        if isinstance(x, list):
            return [s for s in (scalar(e) for e in x) if s is not None]
        s = scalar(x) if x is not None else None
        return [] if s is None else [s]
    payload = (ev.get("event") or {}).get("payload")
    if not isinstance(payload, list):
        return []
    if field.startswith("#"):
        i = int(field[1:])
        if 1 <= i <= len(payload) and isinstance(payload[i - 1].get("value"), str):
            return [payload[i - 1]["value"]]
        return []
    out = []
    for e in payload:
        name = e.get("name")
        if name is not None:
            ok = name == field
        else:
            ok = isinstance(e.get("path"), str) and e["path"].split("/")[-1] == field
        if ok and isinstance(e.get("value"), str):
            out.append(e["value"])
    return out


def op_holds(op, s, v):
    if op == "equals":
        return s == v
    if op == "starts_with":
        return s.startswith(v)
    if op == "ends_with":
        return s.endswith(v)
    if op == "contains":
        return v in s
    if op == "path_suffix":
        return s.endswith(v) or s == v[1:]
    if op == "path_within":
        return op_holds("path_suffix", s, v) or (v + "\\") in s or s.startswith(v[1:] + "\\")
    raise ValueError(op)


def cond_holds(c, ev):
    vals = [fold(x) for x in values(ev, c["field"])]
    want = [fold(v) for v in c["values"]]
    hit = any(op_holds(c["op"], s, v) for s in vals for v in want)
    return hit != bool(c.get("negate", False))


def verdict(rule, ev):
    """'no' (not a candidate), 'candidate' or 'match'."""
    src = ev.get("source") or {}
    if src.get("artifact") != rule["artifact"]:
        return "no"
    if rule["artifact"] == "evtx":
        e = ev.get("event") or {}
        prov = fold(e.get("provider") or "")
        chan = fold(e.get("channel") or "")
        if not prov or prov not in [fold(p) for p in rule["provider"]]:
            return "no"
        if not chan or chan not in [fold(c) for c in rule["channel"]]:
            return "no"
        if rule.get("event_id") and (e.get("event_id") or "") not in rule["event_id"]:
            return "candidate"
    if all(cond_holds(c, ev) for c in rule.get("where", [])):
        return "match"
    return "candidate"


def label(f):
    return f.split("/")[-1] if f.startswith("/") else f


def expected_row(rules, pivot, matched, n, sha, ev):
    row = {
        "wlp_schema": "wlp.pivot/1",
        "pivot": pivot,
        "rules": [r["id"] for r in matched],
        "timeline_line": n,
        "timeline_line_sha256": sha,
        "time": ev.get("time"),
        "source": ev.get("source"),
        "locator": ev.get("locator"),
    }
    if ev["source"]["artifact"] == "evtx":
        e = ev.get("event") or {}
        row["summary"] = {k: e.get(k) for k in ("provider", "channel", "event_id", "event_record_id", "computer")}
    fields = {}
    for r in matched:
        for f in r["fields"]:
            lb = label(f)
            if lb in fields:
                continue
            vs = values(ev, f)
            if len(vs) == 1:
                fields[lb] = vs[0]
            elif len(vs) > 1:
                fields[lb] = vs
    row["fields"] = fields
    return row


def load_rules(path):
    raw = open(path, "rb").read()
    rs = json.loads(raw)
    return rs, hashlib.sha256(raw).hexdigest()


def check_cases(cases, rules_path):
    rs, _ = load_rules(rules_path)
    bad, n = [], 0
    pos = {r["id"]: 0 for r in rs["rules"]}
    neg = {r["id"]: 0 for r in rs["rules"]}
    for i, line in enumerate(open(cases, encoding="utf-8"), 1):
        if not line.strip():
            continue
        case = json.loads(line)
        n += 1
        got = sorted(r["id"] for r in rs["rules"] if verdict(r, case["event"]) == "match")
        want = sorted(case["expect"])
        if got != want:
            bad.append("case %d (%s): got %s, want %s" % (i, case["name"], got, want))
        for rid in want:
            if rid in pos:
                pos[rid] += 1
        for rid in case.get("lookalike_of", []):
            if rid in neg:
                neg[rid] += 1
    for rid in pos:
        if pos[rid] == 0:
            bad.append("rule %s has no positive case" % rid)
        if neg[rid] == 0:
            bad.append("rule %s has no look-alike case" % rid)
    print(json.dumps({"cases": n, "rules": len(rs["rules"]), "problems": bad[:50], "problem_count": len(bad)}, indent=1))
    return 1 if bad else 0


class PivotFile:
    def __init__(self, path):
        self.f = open(path, "rb")
        self.h = hashlib.sha256()
        self.lines = 0
        self.bytes = 0

    def next(self):
        line = self.f.readline()
        if not line:
            return None
        self.h.update(line)
        self.lines += 1
        self.bytes += len(line)
        if not line.endswith(b"\n"):
            raise ValueError("unterminated line")
        return json.loads(line)


def check_output(out, rules_path):
    rs, rules_sha = load_rules(rules_path)
    m = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    bad = []
    mp = m["pivots"]
    if mp["ruleset"]["sha256"] != rules_sha:
        bad.append("manifest names rule set %s, %s is %s" % (mp["ruleset"]["sha256"], rules_path, rules_sha))
    by_pivot = {p: [r for r in rs["rules"] if r["pivot"] == p] for p in PIVOTS}
    counts = {p: {r["id"]: {"matches": 0, "candidates": 0} for r in by_pivot[p]} for p in PIVOTS}
    by_source = {p: {} for p in PIVOTS}
    files = {p: PivotFile(os.path.join(out, "pivots", p + ".jsonl")) for p in PIVOTS}
    nxt = {p: files[p].next() for p in PIVOTS}
    rows = {p: 0 for p in PIVOTS}
    n = 0
    with open(os.path.join(out, "timeline.jsonl"), "rb") as tl:
        for raw in tl:
            n += 1
            ev = json.loads(raw)
            sha = hashlib.sha256(raw[:-1]).hexdigest()
            for p in PIVOTS:
                matched = []
                for r in by_pivot[p]:
                    v = verdict(r, ev)
                    if v != "no":
                        counts[p][r["id"]]["candidates"] += 1
                    if v == "match":
                        counts[p][r["id"]]["matches"] += 1
                        matched.append(r)
                if not matched:
                    continue
                want = expected_row(rs, p, matched, n, sha, ev)
                got = nxt[p]
                if got != want:
                    if len(bad) < 50:
                        bad.append("%s: timeline line %d: expected row %s, file has %s" % (
                            p, n, json.dumps(want)[:300], json.dumps(got)[:300] if got else "nothing"))
                    # resynchronise: skip file rows for earlier lines
                    while got is not None and got.get("timeline_line", 0) <= n:
                        got = files[p].next()
                    nxt[p] = got
                else:
                    nxt[p] = files[p].next()
                rows[p] += 1
                sid = ev["source"]["source_id"]
                by_source[p][sid] = by_source[p].get(sid, 0) + 1
    for p in PIVOTS:
        while nxt[p] is not None:
            bad.append("%s: extra row for timeline line %s" % (p, nxt[p].get("timeline_line")))
            nxt[p] = files[p].next()
        rec = mp["pivots"][p]
        if rec["rows"] != rows[p]:
            bad.append("%s: manifest rows %d, recomputed %d" % (p, rec["rows"], rows[p]))
        if rec["rules"] != counts[p]:
            bad.append("%s: manifest rule counts differ from recomputed ones" % p)
        if rec["rows_by_source"] != by_source[p]:
            bad.append("%s: manifest rows_by_source differ" % p)
        o = m["outputs"].get("pivots/%s.jsonl" % p)
        f = files[p]
        if not o or o["lines"] != f.lines or o["bytes"] != f.bytes or o["sha256"] != f.h.hexdigest():
            bad.append("%s: output lines/bytes/SHA-256 differ from the manifest" % p)
    if mp["timeline_lines_read"] != n:
        bad.append("timeline_lines_read %d, timeline has %d" % (mp["timeline_lines_read"], n))
    summary = {
        "timeline_lines": n,
        "rows": rows,
        "rules_matched": sum(1 for p in PIVOTS for c in counts[p].values() if c["matches"]),
        "rules_with_candidates": sum(1 for p in PIVOTS for c in counts[p].values() if c["candidates"]),
        "rules": len(rs["rules"]),
        "problems": bad[:50],
        "problem_count": len(bad),
    }
    print(json.dumps(summary, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) == 3 and a[0] == "--cases":
        sys.exit(check_cases(a[1], a[2]))
    if len(a) == 2:
        sys.exit(check_output(a[0], a[1]))
    print(__doc__)
    sys.exit(64)
