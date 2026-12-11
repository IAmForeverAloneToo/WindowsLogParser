#!/usr/bin/env python3
"""Compare WLP's outlook_pst events with the libpff reference, field by field.

    python3 -I tools/pst-eval/compare.py <wlp-out-dir> <relative-path>=<reference.jsonl> ...

For each file: WLP's events are grouped by message (locator node_id); every
event of one message must carry the same body apart from `kind`, one event
per time the message records (or one `no_time` event). Each message is then
compared with the reference's (tools/pst-eval/pypff_pst.py): folder path,
every property WLP writes, each time as a raw FILETIME, appointment start,
end and location, each attachment and each recipient. Prints a JSON summary
(per file: messages on each side, and every difference, by field) and exits
1 if anything differs that is not listed in --expected.
"""

import argparse
import datetime
import collections
import json
import sys

TEXT = {"message_class": "001A", "subject": "0037", "sent_representing_name": "0042",
        "sender_name": "0C1A", "sender_email_address": "0C1F", "display_bcc": "0E02",
        "display_cc": "0E03", "display_to": "0E04", "internet_message_id": "1035"}
INTS = {"message_flags": "0E07", "message_size": "0E08"}
TIMES = {"submitted": ("PidTagClientSubmitTime", "0039"), "delivered": ("PidTagMessageDeliveryTime", "0E06"),
         "created": ("PidTagCreationTime", "3007"), "modified": ("PidTagLastModificationTime", "3008")}
MAX_TEXT = 32 * 1024


def cut(s):
    return s[:MAX_TEXT] if isinstance(s, str) else s


def ft_of(t):
    """The FILETIME an event's time stands for (raw for an invalid one)."""
    if t["status"] == "valid":
        return t["filetime"]
    if t.get("raw") is not None:
        r = int(t["raw"])
        return r - (1 << 64) if r >= 1 << 63 else r
    return None


def ft_text(ft):
    """A FILETIME written the way WLP writes one inside an event body."""
    if ft is None:
        return None
    try:
        d = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=ft // 10)
    except OverflowError:
        return None
    return d.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % (ft % 10_000_000)


def load_wlp(out, rel):
    msgs = {}
    problems = []
    with open(f"{out}/timeline.jsonl", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            o = json.loads(line)
            if o["source"]["relative_path"] != rel or o["source"]["artifact"] != "outlook_pst":
                continue
            b = o["outlook_pst"]
            nid = o["locator"]["node_id"]
            if b["node_id"] != nid:
                problems.append(f"line {n}: locator node_id {nid} but body {b['node_id']}")
            kind = b["kind"]
            body = dict(b, kind=None)
            m = msgs.setdefault(nid, {"body": body, "events": {}})
            if m["body"] != body:
                problems.append(f"line {n}: message {nid} has bodies that differ between its events")
            if kind in m["events"]:
                problems.append(f"line {n}: message {nid} has two {kind} events")
            m["events"][kind] = o["time"]
    return msgs, problems


def checked(w):
    """How many values one WLP message puts up for comparison (non-empty only),
    so a run that compares nothing cannot pass unnoticed."""
    b = w["body"]
    n = sum(1 for f in list(TEXT) + list(INTS) if b[f] not in (None, ""))
    n += len([k for k in w["events"] if k != "no_time"])
    for x in b["attachments"]:
        n += sum(1 for v in x.values() if v not in (None, ""))
    for x in b["recipients"]:
        n += sum(1 for v in x.values() if v not in (None, ""))
    return n


def compare(w, r):
    """Differences between one WLP message and its reference: [(field, wlp, ref)]."""
    d = []
    b = w["body"]
    p = r["props"]
    if (b["folder"] or "") != (r["folder"] or ""):
        d.append(("folder", b["folder"], r["folder"]))
    for f, pid in TEXT.items():
        if b[f] != cut(p.get(pid)):
            d.append((f, b[f], p.get(pid)))
    for f, pid in INTS.items():
        if b[f] != p.get(pid):
            d.append((f, b[f], p.get(pid)))
    if b["has_attachments"] != p.get("0E1B"):
        d.append(("has_attachments", b["has_attachments"], p.get("0E1B")))
    appointment = (p.get("001A") or "").lower().startswith("ipm.appointment")
    want = {k: p[pid] for k, (_, pid) in TIMES.items() if p.get(pid) is not None}
    if appointment:
        for k, name in (("appointment_start", "appointment_start"), ("appointment_end", "appointment_end")):
            if r.get(name) is not None:
                want[k] = r[name]
        if b["location"] != cut(r.get("location")):
            d.append(("location", b["location"], r.get("location")))
    got = {k: ft_of(t) for k, t in w["events"].items() if k != "no_time"}
    if got != want:
        d.append(("times", got, want))
    if not want and "no_time" not in w["events"]:
        d.append(("times", "no event", "a no_time event expected"))
    ra = r["attachments"]
    wa = b["attachments"]
    if b["attachment_count"] != len(ra):
        d.append(("attachment_count", b["attachment_count"], len(ra)))
    for i, (x, y) in enumerate(zip(wa, ra)):
        mine = {"0E20": x.get("size"), "3704": x.get("filename"), "3705": x.get("method"),
                "3707": x.get("long_filename"), "370E": x.get("mime_type"), "3001": x.get("display_name")}
        for k, v in mine.items():
            if v != cut(y.get(k)):
                d.append((f"attachment.{k}", v, y.get(k)))
        for k, f in (("3007", "PidTagCreationTime"), ("3008", "PidTagLastModificationTime")):
            want_t = ft_text(y.get(k))
            if want_t is None and y.get(k) is not None:
                # Out of WLP's range: WLP writes the raw value and a reason.
                ok = str(x.get(f, "")).startswith(str(y[k]) + " (")
            else:
                ok = x.get(f) == want_t
            if not ok:
                d.append((f"attachment.{f}", x.get(f), y.get(k)))
    rr = r["recipients"]
    if b["recipient_count"] != len(rr):
        d.append(("recipient_count", b["recipient_count"], len(rr)))
    kinds = {1: "to", 2: "cc", 3: "bcc"}
    mine = sorted(json.dumps([x["type"], x["name"], x["email_address"], x["smtp_address"]]) for x in b["recipients"])
    theirs = sorted(json.dumps([kinds.get((y.get("0C15") or 0) & 0x0F, (y.get("0C15") or 0) & 0x0F if y.get("0C15") is not None else None),
                                cut(y.get("3001")), cut(y.get("3003")), cut(y.get("39FE"))]) for y in rr)
    if mine != theirs:
        d.append(("recipients", mine, theirs))
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("pairs", nargs="+")
    ap.add_argument("--expected", help="JSON of known differences: {rel: {field: count}}")
    a = ap.parse_args()
    expected = json.load(open(a.expected)) if a.expected else {}
    summary = {}
    bad = False
    for pair in a.pairs:
        rel, ref_path = pair.split("=", 1)
        wlp, problems = load_wlp(a.out, rel)
        ref = {}
        for line in open(ref_path, encoding="utf-8"):
            o = json.loads(line)
            ref[o["node_id"]] = o
        fields = collections.Counter()
        examples = {}
        values = 0
        for nid in sorted(set(wlp) & set(ref)):
            values += checked(wlp[nid])
            for f, x, y in compare(wlp[nid], ref[nid]):
                fields[f] += 1
                examples.setdefault(f, [nid, x, y])
        only_wlp = sorted(set(wlp) - set(ref))
        only_ref = sorted(set(ref) - set(wlp))
        s = {"wlp_messages": len(wlp), "reference_messages": len(ref), "values_compared": values, "only_wlp": only_wlp[:20],
             "only_reference": only_ref[:20], "consistency_problems": problems[:20],
             "differences": dict(sorted(fields.items())), "examples": examples}
        summary[rel] = s
        exp = expected.get(rel, {})
        if only_wlp or only_ref or problems or dict(fields) != exp or (wlp and not values):
            bad = True
    print(json.dumps(summary, indent=1, ensure_ascii=False, default=str))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
