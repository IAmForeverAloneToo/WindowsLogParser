#!/usr/bin/env python3
"""Compare WLP's ETL events with Windows' own reader, tracerpt.

Usage (on Windows): compare_tracerpt.py WLP_OUT_DIR XML_DIR ETL_FILE...

For each ETL file, XML_DIR/<file name>.xml must be what
`tracerpt <file> -of XML -o <xml> -y` wrote. tracerpt reads the file
through the Windows event tracing consumer API (OpenTrace/ProcessTrace) and
renders each event with TDH, so it is an independent reading of the
container, of the clock conversion and of the payloads, by Microsoft's code.

Events are matched on (provider GUID, event id, opcode, version, process id,
thread id, time): tracerpt delivers them in time order, WLP in file order,
so they are compared as multisets. tracerpt reports every record with a
kernel header (and the log file header) under SystemTraceControlGuid, with
0xFFFFFFFF for a missing process or thread id, so WLP's kernel events are
keyed the same way. tracerpt prints TimeCreated with fewer
digits than 100 ns on some versions, so WLP's time is cut to the digits
tracerpt printed before comparing; the number of digits is reported.

For events WLP decodes (TraceLogging, kernel Process and Image), every field
both readers name is compared after normalising numbers (decimal and 0x
hex compare as integers) and booleans; a field tracerpt renders in a form
WLP does not write (for example an account name in place of a SID) is
counted as not comparable and listed, never as equal.

The log file header record is compared through WLP's trace_start event.
Exit status 1 when an event or a value differs, or a file has no events in
common.
"""

import collections
import datetime
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
TRACE_NS = "{http://schemas.microsoft.com/win/2004/08/events/trace}"
# SystemTraceControlGuid (evntrace.h), the NT Kernel Logger's provider.
SYSTEM_TRACE_GUID = "{9E814AAD-3204-11D2-9A82-006008A86939}"
# Well-known SIDs (Microsoft's "Well-known SIDs" reference) and the account
# names Windows gives them.
WELL_KNOWN_SIDS = {
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE",
    "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE",
}
# EventTraceEvent, the class of the log file header record.
HEADER_CLASS_GUID = "{68FDD900-4A3E-11D1-84F4-0000F80464E3}"
KERNEL_RECORDS = ("system", "compact_system", "perfinfo")
NO_ID = 0xFFFFFFFF


def local(tag):
    return tag.rsplit("}", 1)[-1]


def norm_time(s):
    """ISO time from tracerpt -> (UTC 'YYYY-MM-DDTHH:MM:SS', fraction digits)."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)?$", s or "")
    if not m:
        return None
    base, frac, tz = m.group(1), m.group(2) or "", m.group(3) or "Z"
    d = datetime.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
    if tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        d -= sign * datetime.timedelta(hours=int(tz[1:3]), minutes=int(tz[4:6]))
    return d.strftime("%Y-%m-%dT%H:%M:%S"), frac


def num(v):
    if v is None:
        return None
    v = v.strip()
    try:
        return int(v, 16) if v.lower().startswith("0x") else int(v)
    except ValueError:
        return None


def norm_value(v):
    if v is None:
        return None
    n = num(v)
    if n is not None:
        return n
    low = v.strip().lower()
    if low in ("true", "false"):
        return low == "true"
    if re.fullmatch(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}", low):
        return low
    try:
        return float(low)
    except ValueError:
        pass
    # An XML parser turns every CRLF and lone CR into LF (XML 1.0, 2.11 End-of-Line
    # Handling), so tracerpt's text cannot carry them.
    return v.rstrip("\x00").replace("\r\n", "\n").replace("\r", "\n")


def read_tracerpt(path):
    events = []
    for _, el in ET.iterparse(path, events=("end",)):
        if local(el.tag) != "Event":
            continue
        sysel = el.find(NS + "System")
        if sysel is None:
            el.clear()
            continue
        g = lambda name: sysel.find(NS + name)
        prov = g("Provider")
        tc = g("TimeCreated")
        ex = g("Execution")
        data = {}
        ed = el.find(NS + "EventData")

        def collect(node, prefix):
            # A TraceLogging struct is a ComplexData element; WLP names its
            # members "Struct.Member".
            for d in node:
                name = d.get("Name")
                if name is None:
                    continue
                if local(d.tag) == "ComplexData":
                    collect(d, prefix + name + ".")
                else:
                    # An array is one Data element per item (TraceLogging
                    # writes its length as "<name>.Count" too).
                    data.setdefault(prefix + name, []).append(d.text or "")

        if ed is not None:
            collect(ed, "")
        # For a kernel event tracerpt gives SystemTraceControlGuid (or no
        # provider at all) and the event's MOF class GUID here.
        eg = el.find(".//" + TRACE_NS + "EventGuid")
        event_guid = (eg.text or "").strip().upper() if eg is not None else ""
        ev = {
            "guid": (prov.get("Guid") or "").upper() if prov is not None else "",
            "provider": prov.get("Name") if prov is not None else None,
            "event_id": num(g("EventID").text if g("EventID") is not None else None),
            "version": num(g("Version").text if g("Version") is not None else None),
            "opcode": num(g("Opcode").text if g("Opcode") is not None else None),
            "pid": num(ex.get("ProcessID")) if ex is not None else None,
            "tid": num(ex.get("ThreadID")) if ex is not None else None,
            "time": tc.get("SystemTime") if tc is not None else None,
            "data": data,
            "event_guid": event_guid,
        }
        events.append(ev)
        el.clear()
    return events


def filetime_text(ticks):
    """A FILETIME as WLP writes it: UTC, 7 fraction digits, Z."""
    secs, frac = divmod(ticks, 10**7)
    d = datetime.datetime(1601, 1, 1) + datetime.timedelta(seconds=secs)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % frac


def key(guid, event_id, opcode, version, pid, tid, time):
    return (guid, event_id, opcode, version, pid, tid, time)


def main():
    out, xml_dir, files = sys.argv[1], sys.argv[2], sys.argv[3:]
    wlp = collections.defaultdict(list)
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            v = json.loads(line)
            if v["source"]["artifact"] != "etl" or v["etl"]["kind"] == "trace_end":
                continue
            wlp[os.path.basename(v["source"]["relative_path"])].append(v)
    bad = 0
    for path in files:
        name = os.path.basename(path)
        tr = read_tracerpt(os.path.join(xml_dir, name + ".xml"))
        digits = collections.Counter(len((norm_time(e["time"]) or ("", ""))[1]) for e in tr)
        # tracerpt pads to 9 digits (nanoseconds); ETL times are 100 ns ticks.
        prec = min(min(digits), 7) if digits else 7
        trk = collections.defaultdict(list)
        unparsed_times = 0
        for e in tr:
            t = norm_time(e["time"])
            if t is None:
                unparsed_times += 1
                continue
            ts = t[0] + "." + t[1][:prec] if prec else t[0]
            g = e["guid"]
            if g in (SYSTEM_TRACE_GUID, "") and e["event_guid"]:
                g = e["event_guid"]
            trk[key(g, e["event_id"], e["opcode"], e["version"], e["pid"], e["tid"], ts)].append(e)
        matched = 0
        only_wlp = []
        compared = 0
        equal = 0
        not_comparable = collections.Counter()
        diffs = []
        for v in wlp[name]:
            w = v["etl"]
            t = v["time"]
            if t["status"] != "valid":
                only_wlp.append(f"item {v['locator']['item']}: time {t['status']}")
                continue
            base, frac = t["value"][:19], t["value"][20:27]
            ts = base + "." + frac[:prec] if prec else base
            header = w["kind"] == "trace_start"
            # tracerpt reports every record with a kernel header (the log file
            # header among them) under the kernel logger's provider GUID,
            # SystemTraceControlGuid, where WLP names the event's MOF class;
            # and a header without process and thread ids as 0xFFFFFFFF.
            kernel = header or w.get("record_type") in KERNEL_RECORDS
            # Kernel events are keyed on their MOF class GUID, which both
            # name (tracerpt in ExtendedTracingInfo/EventGuid).
            guid = HEADER_CLASS_GUID if header else (w.get("provider_guid") or "")
            eid = 0 if header else (w.get("event_id") if w.get("event_id") is not None else 0)
            op = 0 if header else w.get("opcode", 0)
            ver = None if header else w.get("version")
            pid = w.get("process_id")
            tid = w.get("thread_id")
            if kernel:
                pid = NO_ID if pid is None else pid
                tid = NO_ID if tid is None else tid
            k = key(guid, eid, op, ver, pid, tid, ts)
            cands = trk.get(k)
            if not cands and header:
                # The header's version as tracerpt reports it is not in WLP's
                # trace_start body: match on everything else.
                for kk, c in trk.items():
                    if c and kk[0] == k[0] and kk[1:3] == k[1:3] and kk[4:] == k[4:]:
                        cands = c
                        break
            if not cands:
                only_wlp.append(f"item {v['locator']['item']} {w.get('provider', guid)} event {eid} opcode {op} v{ver} pid {w.get('process_id')} tid {w.get('thread_id')} at {t['value']}")
                continue
            e = cands.pop(0)
            matched += 1
            for fld in w.get("fields", []):
                if fld["name"] not in e["data"]:
                    not_comparable[f"field only in WLP: {fld['name']}"] += 1
                    continue
                items = e["data"][fld["name"]]
                if len(items) == 1:
                    theirs = items[0]
                elif isinstance(fld["value"], str):
                    # WLP writes an array of UTF-16 or ANSI characters shown as
                    # a string (OutType String) as one string; tracerpt as one
                    # Data element per character.
                    theirs = "".join(items)
                else:
                    theirs = items
                a, b = norm_value(fld["value"]), norm_value(theirs)
                if len(items) > 1 and isinstance(fld["value"], str):
                    # Character by character: each CR is its own element, so
                    # XML line-end handling turns it into LF on its own.
                    a = fld["value"].rstrip("\x00").replace("\r", "\n")
                    b = theirs
                if fld["type"] == "SID" and not str(theirs).startswith("S-1-"):
                    # tracerpt renders a SID as the analysis machine's account
                    # name. The well-known service SIDs name the same account
                    # everywhere, so those are compared; the rest are not.
                    acct = WELL_KNOWN_SIDS.get(str(fld["value"]))
                    if acct is None:
                        not_comparable[f"{fld['name']}: tracerpt renders {theirs!r} (not a SID string)"] += 1
                        continue
                    a, b = acct, theirs.lstrip("\\")
                compared += 1
                if fld["type"] == "FILETIME" and isinstance(b, int) and not isinstance(b, bool):
                    # tracerpt renders a kernel MOF FILETIME as its integer.
                    b = filetime_text(b)
                if fld["type"] in ("FILETIME", "SYSTEMTIME") and isinstance(b, str):
                    # Compare the instant; tracerpt prints its own format.
                    na, nb = norm_time(str(a)), norm_time(b)
                    if na and nb and na[0] == nb[0] and (na[1] + "0" * 9)[:9] == (nb[1] + "0" * 9)[:9]:
                        equal += 1
                        continue
                if a == b:
                    equal += 1
                else:
                    diffs.append(f"item {v['locator']['item']} ({w.get('event_name')}) {fld['name']}: WLP {fld['value']!r}, tracerpt {theirs!r}")
        only_tr = [e for c in trk.values() for e in c]
        ok = not diffs and not only_wlp and not only_tr and matched > 0
        print(f"{name}: tracerpt {len(tr)} events, WLP {len(wlp[name])}; matched {matched} "
              f"(time compared to {prec} fraction digits); {compared} field values compared, {equal} equal: "
              + ("OK" if ok else "DIFFERS"))
        if unparsed_times:
            print(f"    {unparsed_times} tracerpt events with an unreadable TimeCreated")
        for k2, n in sorted(not_comparable.items()):
            print(f"    not comparable: {k2} ({n})")
        for label, items in (("only in WLP", only_wlp), ("only in tracerpt", [
                f"{e['provider']} {e['guid']} event {e['event_id']} opcode {e['opcode']} v{e['version']} pid {e['pid']} tid {e['tid']} at {e['time']}"
                for e in only_tr]), ("differs", diffs)):
            for s in items[:15]:
                print(f"    {label}: {s}")
            if len(items) > 15:
                print(f"    {label}: ... {len(items) - 15} more")
        bad += not ok
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
