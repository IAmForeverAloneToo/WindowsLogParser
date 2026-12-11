#!/usr/bin/env python3
"""Second reference for the Outlook PST/OST reader: libpst's lspst.

lspst (pst-utils, libpst 0.6.76) prints one line per item it can read:
`Email<TAB>From: ...<TAB>Subject: ...` and `Appointment<TAB>SUMMARY: ...`,
plus `Folder "..."` lines. This compares the multiset of e-mail and
appointment subjects with the subjects in WLP's timeline for the same file.

libpst does not list every item WLP and libpff read (it prints contacts by
name and skips distribution lists), and it cannot read Outlook 2013 OST files
(wVer 36) at all, so only files libpst lists completely are passed here, and
every other line kind is counted and reported, never matched.

Usage: lspst_compare.py <wlp-out> rel=lspst-output.txt ...
Exit 1 when a subject multiset differs or a file compares no item.
"""
import collections
import json
import sys


def wlp_subjects(out):
    by_rel = collections.defaultdict(dict)
    with open(f"{out}/timeline.jsonl", encoding="utf-8") as fh:
        for line in fh:
            o = json.loads(line)
            if o["source"]["artifact"] != "outlook_pst":
                continue
            b = o["outlook_pst"]
            by_rel[o["source"]["relative_path"]][b["node_id"]] = b["subject"] or ""
    return by_rel


def lspst_subjects(path):
    subjects = collections.Counter()
    other = collections.Counter()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith('Folder "'):
                continue
            kind = line.split("\t", 1)[0]
            if kind == "Email":
                i = line.find("\tSubject: ")
                subjects[line[i + 10:] if i >= 0 else ""] += 1
            elif kind == "Appointment" and "SUMMARY: " in line:
                subjects[line.split("SUMMARY: ", 1)[1].split("\tSTART:", 1)[0]] += 1
            else:
                other[kind] += 1
    return subjects, other


def main():
    out, pairs = sys.argv[1], sys.argv[2:]
    wlp = wlp_subjects(out)
    bad = False
    summary = {}
    for pair in pairs:
        rel, path = pair.split("=", 1)
        theirs, other = lspst_subjects(path)
        mine = collections.Counter(wlp.get(rel, {}).values())
        s = {"wlp_messages": sum(mine.values()), "lspst_items": sum(theirs.values()),
             "lspst_lines_not_compared": dict(other),
             "only_wlp": dict((mine - theirs).most_common(10)),
             "only_lspst": dict((theirs - mine).most_common(10))}
        summary[rel] = s
        if mine != theirs or not theirs:
            bad = True
    print(json.dumps(summary, indent=1, ensure_ascii=False))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
