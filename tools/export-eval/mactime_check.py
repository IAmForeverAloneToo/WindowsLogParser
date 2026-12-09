"""Read WLP's body file with The Sleuth Kit's mactime and check it saw every line
(test tooling only; mactime is never run by WLP).

usage: python -I tools/export-eval/mactime_check.py <timeline.body> [--mactime PATH]

Runs `mactime -b <body> -z UTC -d -y` and compares its output, entry by entry,
with what the body file says: for every line, one mactime entry per distinct
time value with the m/a/c/b letters of the columns holding it. mactime shows 0
("not set") as 0000-00-00T00:00:00Z. WLP writes no negative time (mactime
drops those), so any negative value is reported as a failure. Prints a JSON
summary; exit status 1 if any entry is missing, extra or different.
"""
import collections
import csv
import datetime
import io
import json
import subprocess
import sys

NO_TIME = "0000-00-00T00:00:00Z"


def main():
    body = sys.argv[1]
    mactime = "mactime"
    if "--mactime" in sys.argv:
        mactime = sys.argv[sys.argv.index("--mactime") + 1]
    want = collections.Counter()
    negative = 0
    lines = 0
    with open(body, encoding="utf-8", newline="\n") as f:
        for raw in f:
            lines += 1
            line = raw.rstrip("\n")
            # WLP percent-encodes '|' in names, so a plain split is right;
            # compare on the inode, the time letters and the source ID at the end.
            fields = line.split("|")
            sid = fields[1][-25:-1]
            a, m, c, b = (int(x) for x in fields[7:11])
            groups = collections.defaultdict(str)
            for letter, v in (("m", m), ("a", a), ("c", c), ("b", b)):
                groups[v] += letter
            for v, letters in groups.items():
                macb = "".join(l if l in letters else "." for l in "macb")
                if v > 0:
                    d = datetime.datetime(1970, 1, 1) + datetime.timedelta(seconds=v)
                    date = "%04d-%s" % (d.year, d.strftime("%m-%dT%H:%M:%SZ"))
                else:
                    date = NO_TIME
                    if v < 0:
                        negative += 1
                want[(date, macb, fields[2], sid)] += 1
    out = subprocess.run([mactime, "-b", body, "-z", "UTC", "-d", "-y"],
                         capture_output=True, check=True).stdout.decode("utf-8")
    got = collections.Counter()
    rows = list(csv.reader(io.StringIO(out)))
    for r in rows[1:]:
        date, _size, macb, _mode, _uid, _gid, meta, name = r[:8]
        got[(date, macb, meta, name[-25:-1])] += 1
    missing = want - got
    extra = got - want
    res = {
        "body_lines": lines,
        "mactime_entries": sum(got.values()),
        "matched_entries": sum((want & got).values()),
        "negative_times": negative,
        "missing": sum(missing.values()),
        "extra": sum(extra.values()),
        "examples": [list(k) for k in list(missing)[:3] + list(extra)[:3]],
    }
    print(json.dumps(res, indent=1))
    return 1 if missing or extra or negative else 0


if __name__ == "__main__":
    sys.exit(main())
