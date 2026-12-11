#!/usr/bin/env python3
"""Compare the fields WLP decodes from ETL files with Airbus CERT's etl-parser.

Usage: compare_etlparser.py WLP_OUT_DIR ETL_FILE...

etl-parser (https://github.com/airbus-cert/etl-parser, the version pinned in
tools/etl-eval/requirements.txt) is an independent Python reader. Two kinds of
event are compared, each in file order:

- TraceLogging events: the event name and every field's name and value;
- kernel Process (types 1, 2, 3, 4, 39) and Image (load, unload, rundown)
  events: every field both readers name.

etl-parser's values are normalised to WLP's text form before comparing:
integers are compared as integers (WLP writes pointers, flags and checksums
in hex), etl-parser's counted and NUL-terminated strings are decoded, its SID
and GUID structures are rendered as text, and a list of UTF-16 code units
(TraceLogging's counted string arrays) is decoded as a string. A field only
one reader names is listed, not counted as a difference.

etl-parser 1.0.1 decodes neither the compressed buffers of
SelfDescribingSingleEvent.etl nor primitive-types.etl (it yields no event
for them), so for those files the script says so and the decoded fields are
checked by WLP's unit tests and the Windows CI comparison instead.

Exit status 1 when any compared value differs.
"""

import collections
import datetime
import json
import os
import sys
import uuid

from construct import Container, ListContainer
from etl.etl import IEtlFileObserver, build_from_stream


# etl-parser 1.0.1 yields no event at all for these files.
READS_NONE = {"SelfDescribingSingleEvent.etl", "primitive-types.etl"}


def norm_ep(v):
    if isinstance(v, Container):
        t = v.get("type")
        if t == "WString":
            return bytes(v.string).decode("utf-16le").rstrip("\x00")
        if t == "CString":
            return bytes(v.string).decode("utf-8", "replace").rstrip("\x00")
        if t == "Guid":
            i = v.inner
            b = i.data1.to_bytes(4, "little") + i.data2.to_bytes(2, "little") + i.data3.to_bytes(2, "little") + bytes(i.data4)
            return "{" + str(uuid.UUID(bytes_le=b)).upper() + "}"
        if "Revision" in v and "SubAuthority" in v:
            ia = int.from_bytes(bytes(v.IdentifierAuthority), "big") if not isinstance(v.IdentifierAuthority, int) else v.IdentifierAuthority
            return "S-%d-%d" % (v.Revision, ia) + "".join("-%d" % s for s in v.SubAuthority)
        return None
    if isinstance(v, (list, ListContainer)):
        try:
            return "".join(chr(c) for c in v).rstrip("\x00")
        except (TypeError, ValueError):
            return None
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, int):
        return v
    if isinstance(v, bytes):
        return v.hex()
    if isinstance(v, str):
        return v.rstrip("\x00")
    return str(v)


def fmt_filetime(t):
    if not t:
        return t
    s, ticks = divmod(t, 10_000_000)
    d = datetime.datetime(1601, 1, 1) + datetime.timedelta(seconds=s)
    return d.strftime("%Y-%m-%dT%H:%M:%S") + ".%07dZ" % ticks


def norm_wlp(v):
    if isinstance(v, str):
        if v.startswith("0x"):
            try:
                return int(v, 16)
            except ValueError:
                return v
        try:
            return int(v)
        except ValueError:
            return v.rstrip("\x00")
    return v


class Collector(IEtlFileObserver):
    def __init__(self):
        self.tl = []
        self.kernel = []

    def on_event_record(self, ev):
        try:
            t = ev.parse_tracelogging()
        except Exception:
            return
        self.tl.append((t.get_name(), [(k, v) for k, v in t.items()]))

    def on_trace_record(self, e):
        pass

    def on_win_trace(self, e):
        pass

    def on_perfinfo_trace(self, o):
        self.k(o)

    def on_system_trace(self, o):
        self.k(o)

    def k(self, o):
        try:
            m = o.get_mof()
        except Exception:
            return
        n = type(m).__name__
        if n.startswith("Process_") and m.event_type in (1, 2, 3, 4, 39) or n in ("ImageLoad", "ImageLoadProcess"):
            self.kernel.append((n, m.event_type, [(k, m.source[k]) for k in m.source if not k.startswith("_")]))


def main():
    out, files = sys.argv[1], sys.argv[2:]
    wlp_tl = collections.defaultdict(list)
    wlp_k = collections.defaultdict(list)
    with open(os.path.join(out, "timeline.jsonl"), encoding="utf-8") as f:
        for line in f:
            v = json.loads(line)
            if v["source"]["artifact"] != "etl" or "fields" not in v["etl"]:
                continue
            name = os.path.basename(v["source"]["relative_path"])
            item = v["locator"]["item"]
            e = v["etl"]
            if e["event_name"].startswith(("Process/", "Image/")):
                wlp_k[name].append((item, e))
            else:
                wlp_tl[name].append((item, e))
    bad = 0
    for path in files:
        name = os.path.basename(path)
        c = Collector()
        try:
            with open(path, "rb") as fh:
                build_from_stream(fh.read()).parse(c)
        except Exception as ex:
            print(f"{name}: etl-parser stopped: {type(ex).__name__}: {str(ex)[:160]}")
        tl = [e for _, e in sorted(wlp_tl[name], key=lambda x: x[0])]
        kn = [e for _, e in sorted(wlp_k[name], key=lambda x: x[0])]
        diffs, compared, only = [], 0, collections.Counter()
        if len(c.tl) != len(tl):
            diffs.append(f"TraceLogging events: WLP {len(tl)}, etl-parser {len(c.tl)}")
        for i, ((ename, efields), w) in enumerate(zip(c.tl, tl)):
            if ename != w["event_name"]:
                diffs.append(f"TraceLogging event {i}: name WLP {w['event_name']!r}, etl-parser {ename!r}")
            wf = {f["name"]: f["value"] for f in w["fields"]}
            for k, v in efields:
                if k not in wf:
                    only["etl-parser: " + k] += 1
                    continue
                compared += 1
                a, b = norm_wlp(wf[k]), norm_ep(v)
                if a != b:
                    diffs.append(f"TraceLogging event {i} ({ename}) {k}: WLP {a!r}, etl-parser {b!r}")
        if len(c.kernel) != len(kn):
            diffs.append(f"kernel Process/Image events: WLP {len(kn)}, etl-parser {len(c.kernel)}")
        for i, ((cls, etype, efields), w) in enumerate(zip(c.kernel, kn)):
            if w.get("opcode") != etype:
                diffs.append(f"kernel event {i}: type WLP {w.get('opcode')}, etl-parser {etype}")
            wf = {f["name"]: f["value"] for f in w["fields"]}
            ef = dict(efields)
            if "SignatureLevel" in ef:
                # Microsoft's Image_Load MOF class has one uint32 Reserved0
                # here; etl-parser reads it as SignatureLevel (byte),
                # SignatureType (byte) and Reserved0 (u16).
                ef["Reserved0"] = ef.pop("SignatureLevel") | ef.pop("SignatureType") << 8 | ef["Reserved0"] << 16
                efields = list(ef.items())
            for k, v in efields:
                key = {"Sid": "UserSID", "ImageChecksum": "ImageCheckSum"}.get(k, k)
                if key not in wf:
                    only["etl-parser: " + k] += 1
                    continue
                b = norm_ep(v)
                if b is None:
                    only["etl-parser (not comparable): " + k] += 1
                    continue
                compared += 1
                a = norm_wlp(wf[key])
                if k == "ExitTime" and isinstance(a, str):
                    # WLP renders the FILETIME; compare the ticks.
                    b = fmt_filetime(b)
                if a != b:
                    diffs.append(f"kernel event {i} ({cls} type {etype}) {k}: WLP {a!r}, etl-parser {b!r}")
        if name in READS_NONE and not c.tl and not c.kernel:
            print(f"{name}: etl-parser yields no event for this file (known, see the docstring); not compared")
            continue
        status = "OK" if not diffs else "DIFFERS"
        print(f"{name}: {len(c.tl)} TraceLogging and {len(c.kernel)} Process/Image events from etl-parser, "
              f"{compared} values compared: {status}")
        for k, n in sorted(only.items()):
            print(f"    field only {k} ({n} events)")
        for d in diffs[:20]:
            print("   ", d)
        if len(diffs) > 20:
            print(f"    ... {len(diffs) - 20} more")
        bad += bool(diffs)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
