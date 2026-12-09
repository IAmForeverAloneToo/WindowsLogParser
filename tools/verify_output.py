"""Independent check of a WLP output directory (test tooling, not used by WLP).

usage: python -I tools/verify_output.py <output-dir> <input-dir>

Written separately from WLP's own read-back. It re-reads every export and the
input files and checks:
  - every file listed in manifest.json still has the recorded SHA-256 (inputs unchanged)
  - per-file event / error / warning counts in the exports equal the manifest's
  - dispositions agree with the counts
  - every event and error carries source_id, relative_path, evidence_instance
  - every EVTX event's record locator points at a whole record in the input file
    (header magic, and the trailing copy of its size unless the event carries
    WLP's note that the copy does not match) whose record number and header
    FILETIME equal the event's
  - every registry key event read from the primary file (locator image
    "primary") points at an allocated nk cell whose last-write FILETIME and
    name equal the event's; events from a replayed image are counted, since
    their bytes may come from a transaction log
  - every valid time's text equals its FILETIME computed here with integer arithmetic
  - the timeline is in order
  - output SHA-256s and line counts equal the manifest's
Prints a JSON summary; exit status 1 on any failure.
"""
import collections
import datetime
import hashlib
import json
import os
import struct
import sys

EPOCH = datetime.datetime(1601, 1, 1)


def ft_text(ticks):
    sec, frac = divmod(ticks, 10_000_000)
    dt = EPOCH + datetime.timedelta(seconds=sec)
    return dt.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % frac


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def check_key(o, h, n, f, problems, counts):
    loc = o["locator"]
    if loc.get("image") != "primary":
        counts["recovered_image_not_checked"] += 1
        return
    if loc["file_offset"] != loc["cell_offset"] + 4096:
        problems.append("event line %d: file_offset is not 4096 + cell_offset" % n)
    h.seek(loc["file_offset"])
    cell = h.read(4 + 76)
    if len(cell) < 80:
        problems.append("event line %d: no key cell at %s:%d" % (n, f["relative_path"], loc["file_offset"]))
        return
    size, sig, flags, lw = struct.unpack("<i2sHQ", cell[:16])
    if size >= 0 or sig != b"nk":
        problems.append("event line %d: no allocated nk cell at %s:%d" % (n, f["relative_path"], loc["file_offset"]))
        return
    t = o["time"]
    got = t.get("filetime") if t["status"] == "valid" else int(t.get("raw") or 0)
    if got != lw:
        problems.append("event line %d: nk last-write %d, event says %s" % (n, lw, got))
    name_len = struct.unpack("<H", cell[4 + 72:4 + 74])[0]
    raw = h.read(name_len)
    name = raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16-le", "replace")
    if name != o["registry"]["key_name"]:
        problems.append("event line %d: nk name %r, event says %r" % (n, name, o["registry"]["key_name"]))
    counts["checked_against_primary_file"] += 1


def main(out, inp):
    problems = []
    m = json.load(open(os.path.join(out, "manifest.json"), encoding="utf-8"))
    if m.get("status") != "complete":
        problems.append("manifest status is %r" % m.get("status"))
    files = {f["source_id"]: f for f in m["files"]}
    if len(files) != len(m["files"]):
        problems.append("duplicate source_id in manifest")
    # inputs unchanged
    for f in m["files"]:
        if f.get("sha256"):
            p = os.path.join(inp, *f["relative_path"].split("/"))
            if sha256(p) != f["sha256"]:
                problems.append("input changed: " + f["relative_path"])
    # outputs as recorded
    for name in ("timeline.jsonl", "errors.jsonl", "report.md"):
        rec = m["outputs"][name]
        p = os.path.join(out, name)
        if sha256(p) != rec["sha256"]:
            problems.append(name + ": sha256 differs from manifest")
        with open(p, "rb") as fh:
            data = fh.read() if name == "report.md" else None
        if data is not None and (data.count(b"\n") != rec["lines"] or len(data) != rec["bytes"]):
            problems.append(name + ": line or byte count differs from manifest")
    ev = collections.Counter()
    reg_counts = collections.Counter()
    handles = {}
    prev = None
    n = 0
    with open(os.path.join(out, "timeline.jsonl"), "rb") as fh:
        for raw in fh:
            n += 1
            o = json.loads(raw)
            s = o["source"]
            for k in ("source_id", "relative_path", "evidence_instance"):
                if not s.get(k):
                    problems.append("event line %d: no %s" % (n, k))
            sid = s["source_id"]
            ev[sid] += 1
            f = files.get(sid)
            if f is None:
                problems.append("event line %d: unknown source" % n)
                continue
            loc = o["locator"]
            p = os.path.join(inp, *f["relative_path"].split("/"))
            if sid not in handles:
                handles[sid] = open(p, "rb")
            h = handles[sid]
            if s.get("artifact") == "registry_hive":
                check_key(o, h, n, f, problems, reg_counts)
                times = ("time",)
            else:
                times = ("time", "written_time")
            h.seek(loc["file_offset"])
            hdr = h.read(24)
            if s.get("artifact") == "registry_hive":
                pass
            elif len(hdr) < 24 or hdr[:4] != b"**\x00\x00":
                problems.append("event line %d: no record header at %s:%d" % (n, f["relative_path"], loc["file_offset"]))
            else:
                _, size, recno, ft = struct.unpack("<4sIQQ", hdr)
                # a record ends with a copy of its size: checks the locator hits a
                # whole record, not just a magic number
                h.seek(loc["file_offset"] + size - 4)
                tail = h.read(4)
                flagged = any("trailing size copy" in x for x in o.get("notes", []))
                if (size < 28 or len(tail) < 4 or struct.unpack("<I", tail)[0] != size) and not flagged:
                    problems.append("event line %d: record at %s:%d has no matching trailing size" % (n, f["relative_path"], loc["file_offset"]))
                if recno != loc["record_number"]:
                    problems.append("event line %d: record number %d at offset, event says %d" % (n, recno, loc["record_number"]))
                if ft != o["written_time"].get("filetime") and o["written_time"]["status"] == "valid":
                    problems.append("event line %d: header FILETIME %d, event says %s" % (n, ft, o["written_time"].get("filetime")))
            for tk in times:
                t = o[tk]
                if t["status"] == "valid":
                    if t["value"] != ft_text(t["filetime"]):
                        problems.append("event line %d: %s text %s != %s" % (n, tk, t["value"], ft_text(t["filetime"])))
                elif t["status"] in ("missing", "invalid"):
                    if t.get("value") is not None or t.get("filetime") is not None:
                        problems.append("event line %d: %s %s but has a value" % (n, tk, t["status"]))
                else:
                    problems.append("event line %d: bad time status" % n)
            key = (0, o["time"]["filetime"]) if o["time"]["status"] == "valid" else (1, 0)
            key = key + (s["relative_path"].encode("utf-8"), loc["file_offset"])
            if prev is not None and key < prev:
                problems.append("event line %d: out of order" % n)
            prev = key
    for h in handles.values():
        h.close()
    if n != m["outputs"]["timeline.jsonl"]["lines"]:
        problems.append("timeline line count differs from manifest")
    er = collections.Counter()
    wr = collections.Counter()
    sourceless = 0
    e_lines = 0
    with open(os.path.join(out, "errors.jsonl"), "rb") as fh:
        for raw in fh:
            e_lines += 1
            o = json.loads(raw)
            s = o.get("source")
            if s is None:
                sourceless += 1
                continue
            for k in ("source_id", "relative_path", "evidence_instance"):
                if not s.get(k):
                    problems.append("error line %d: no %s" % (e_lines, k))
            (er if o["severity"] == "error" else wr)[s["source_id"]] += 1
    if e_lines != m["outputs"]["errors.jsonl"]["lines"]:
        problems.append("errors line count differs from manifest")
    disp = collections.Counter()
    for sid, f in files.items():
        disp[f["disposition"]] += 1
        if ev[sid] != f["events"] or er[sid] != f["errors"] or wr[sid] != f["warnings"]:
            problems.append("%s: exports have %d/%d/%d events/errors/warnings, manifest %d/%d/%d" % (
                f["relative_path"], ev[sid], er[sid], wr[sid], f["events"], f["errors"], f["warnings"]))
        d = f["disposition"]
        expect = {
            "parsed_with_events": f["events"] > 0 and f["errors"] == 0,
            "parsed_no_events": f["events"] == 0 and f["errors"] == 0,
            "partial": f["events"] > 0 and f["errors"] > 0,
            "failed": f["events"] == 0 and f["errors"] > 0,
            "unsupported": f["events"] == 0,
            "excluded": f["events"] == 0,
            "not_run": f["events"] == 0,
        }.get(d)
        if not expect:
            problems.append("%s: disposition %s inconsistent with counts" % (f["relative_path"], d))
    if sourceless != m["totals"]["run_level_errors"]:
        problems.append("run-level error count differs")
    summary = {
        "ok": not problems,
        "events": n,
        "error_lines": e_lines,
        "files": len(files),
        "by_disposition": dict(sorted(disp.items())),
        "registry_key_events": dict(sorted(reg_counts.items())),
        "problems": problems[:50],
        "problem_count": len(problems),
    }
    print(json.dumps(summary, indent=1))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
