#!/usr/bin/env python3
"""Compare WLP's ETL events with dissect.etl, record by record.

Usage: compare_dissect.py WLP_OUT_DIR ETL_FILE...

For every record dissect.etl yields, in file order, the WLP event with the
same position (events of one file in locator `item` order, the log file
header's `trace_end` event left out, since it is a second event of the
header record) must agree on: the raw clock value, the FILETIME it converts
to (dissect.etl's `get_filetime_for_event`, exact integer ticks), the
process and thread ids, the provider GUID and the header fields of the
record's kind (group, type and version of a kernel record; event id,
version, channel, level, opcode, task and keywords of an EVENT_HEADER
record). The record counts must agree too.

dissect.etl 3.14 reads the provider GUID of EVENT_HEADER records with
uuid.UUID(bytes=...) (dissect/etl/headers/event.py, line 220) where Windows stores a GUID with its first three fields
little-endian (bytes_le), so its GUIDs for those records are byte-swapped
(Microsoft-Windows-PowerShell {A0C1853B-5C40-4B15-8766-3CF1C58F985A} comes
out as 3b85c1a0-405c-154b-...). This script re-reads dissect's 16 bytes as
bytes_le before comparing, and says so in its output, rather than counting
those as differences.

Exit status 1 when any file differs.
"""

import collections
import json
import os
import sys
import uuid

from dissect.etl.etl import ETL


def guid_text(u):
    return "{" + str(u).upper() + "}"


def main():
    out, files = sys.argv[1], sys.argv[2:]
    wlp = collections.defaultdict(list)
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            v = json.loads(line)
            if v["source"]["artifact"] != "etl":
                continue
            if v["etl"]["kind"] == "trace_end":
                continue
            wlp[os.path.basename(v["source"]["relative_path"])].append(v)
    bad = 0
    for path in files:
        name = os.path.basename(path)
        evs = sorted(wlp.get(name, []), key=lambda v: v["locator"]["item"])
        diffs = []
        swapped = 0
        n = 0
        with open(path, "rb") as fh:
            etl = ETL(fh)
            for i, rec in enumerate(etl):
                n += 1
                if i >= len(evs):
                    continue
                hd = rec.header
                h = hd.header
                w = evs[i]["etl"]
                t = evs[i]["time"]
                kind = type(hd).__name__

                def check(what, mine, theirs):
                    if mine != theirs:
                        diffs.append(f"record {i} ({kind}) {what}: WLP {mine!r}, dissect {theirs!r}")

                raw = hd.time_delta
                check("raw timestamp", w.get("raw_timestamp"), raw)
                check("FILETIME", t.get("filetime"), etl.get_filetime_for_event(raw))
                check("process id", w.get("process_id"), getattr(hd, "process_id", None))
                check("thread id", w.get("thread_id", None), getattr(hd, "thread_id", None))
                if kind in ("SystemHeader", "PerfinfoTraceHeader", "CompactTraceHeader"):
                    if w["kind"] != "trace_start":
                        check("group", w.get("kernel_group"), hd.group)
                        check("opcode", w.get("opcode"), hd.opcode)
                        check("version", w.get("version"), h.Version)
                        check("provider GUID", w.get("provider_guid"), guid_text(hd.provider_id))
                elif kind == "EventHeader":
                    pid = uuid.UUID(bytes_le=hd.provider_id.bytes)
                    if pid != hd.provider_id:
                        swapped += 1
                    check("provider GUID", w.get("provider_guid"), guid_text(pid))
                    for k, field in (("event_id", "Id"), ("version", "Version"), ("channel", "Channel"),
                                     ("level", "Level"), ("opcode", "OpCode"), ("task", "Task")):
                        check(k, w.get(k), getattr(h, field))
                    check("keywords", w.get("keywords"), f"0x{h.Keywords:016X}")
                else:
                    pid = hd.provider_id
                    check("provider GUID", w.get("provider_guid"), guid_text(pid) if pid else None)
        if n != len(evs):
            diffs.append(f"record count: WLP {len(evs)} events (log file header once), dissect {n} records")
        status = "OK" if not diffs else "DIFFERS"
        print(f"{name}: {n} records, {len(evs)} WLP events: {status}"
              + (f" ({swapped} EVENT_HEADER GUIDs re-read as bytes_le)" if swapped else ""))
        for d in diffs[:20]:
            print("   ", d)
        if len(diffs) > 20:
            print(f"    ... {len(diffs) - 20} more")
        bad += bool(diffs)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
