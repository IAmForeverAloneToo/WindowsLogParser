"""Check that Plaso's bodyfile parser reads every line of WLP's body file with the
right time (test tooling only; Plaso is never run or linked by WLP).

usage: python -I tools/export-eval/plaso_bodyfile_check.py <timeline.body> <plaso l2tcsv of it>

Make the second file with:
  log2timeline --parsers bodyfile --storage-file b.plaso timeline.body
  psort -o l2tcsv -w b.csv b.plaso       (time zone UTC, Plaso's default)

Every body line must give exactly one Plaso row (all its non-zero columns
hold one value, so Plaso groups them) whose date, time and MACB are what the
line says: seconds since 1970 in UTC, M/A/C/B from mtime/atime/ctime/crtime.
Rows are joined on the name (as Plaso shows it: it does not decode %XX, and
it replaces commas with spaces) and the inode. Exit status 1 on any difference.
"""
import collections
import datetime
import json
import sys


def plaso_sanitize(s):
    s = s.replace(",", " ").replace("\r", " ").replace("\n", " ")
    if len(s) > 1 and s[0] in "=+-@":
        s = "'" + s
    return s


def main():
    body, csvp = sys.argv[1:3]
    want = collections.Counter()
    n = 0
    with open(body, encoding="utf-8", newline="\n") as f:
        for line in f:
            n += 1
            x = line.rstrip("\n").split("|")
            a, m, c, b = (int(v) for v in x[7:11])
            t = max(a, m, c, b)
            d = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=t)
            macb = ("M" if m else ".") + ("A" if a else ".") + ("C" if c else ".") + ("B" if b else ".")
            want[(plaso_sanitize(x[1]), x[2], d.strftime("%m/%d/") + "%04d" % d.year,
                  d.strftime("%H:%M:%S"), macb)] += 1
    got = collections.Counter()
    rows = 0
    with open(csvp, encoding="utf-8", newline="\n") as f:
        f.readline()
        for line in f:
            rows += 1
            r = line.rstrip("\n").split(",")
            desc = r[10]
            name = desc[:desc.rfind(" Owner identifier: ")]
            got[(name, r[13], r[0], r[1], r[3])] += 1
    missing, extra = want - got, got - want
    res = {"body_lines": n, "plaso_rows": rows, "matched": sum((want & got).values()),
           "missing": sum(missing.values()), "extra": sum(extra.values()),
           "examples": [list(k) for k in list(missing)[:2] + list(extra)[:2]]}
    print(json.dumps(res, indent=1))
    return 1 if missing or extra else 0


if __name__ == "__main__":
    sys.exit(main())
