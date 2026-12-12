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
  - every $MFT event's locator points at a FILE record whose sequence number
    and base reference equal the event's, which holds the event's attribute
    (by type and instance), and whose raw FILETIMEs, read here after applying
    the update sequence fixups, equal the event's times
  - every USN event's locator points at a USN record in the journal whose
    length, version, USN, raw FILETIME, references, reason/source/attribute
    bits and name equal the event's (read here from the bytes, with struct)
  - every registry key event read from the primary file (locator image
    "primary") points at an allocated nk cell whose last-write FILETIME and
    name equal the event's; events from a replayed image are counted, since
    their bytes may come from a transaction log
  - every registry value-parser event (event_type other than key_last_write)
    from the primary file: its key_file_offset holds an allocated nk cell
    with the event's key_last_write; with a value_name, its file_offset holds
    an allocated vk cell of that name, and the event's time is in that value's
    data (read here, big-data cells included): the 8 FILETIME bytes, the FAT
    or POSIX integer in time.raw, or the date text in time.raw as UTF-16;
    a time placed at the key's last-write time must equal the nk's
  - Prefetch, LNK, jump list and Recycle Bin events (artifacts/ in WLP), read here
    from the bytes: an uncompressed Prefetch file's run time or volume creation
    time at the event's offset; a shortcut's header times ([MS-SHLLINK] 2.1),
    the time inside its tracker UUID (RFC 9562 5.1, the UUID found in the file's
    bytes) and its shell items' FAT times (libyal libfwsi: the item's FAT
    modification time, and the 0xbeef0004 block its last two bytes point at for
    creation and access); a $I or INFO2 deletion time and original path.
    Events inside a compound file stream (automatic jump lists) and from MAM
    compressed Prefetch files are counted, not read: the Plaso comparison in CI
    covers them
  - PCA, SetupAPI, Windows Firewall log and PowerShell transcript events: the
    file is decoded here (UTF-8, with or without BOM, or UTF-16LE, with or
    without BOM), the locator's line starts at the locator's byte offset, and
    the time as written (time.raw) is on that line. Its digits give the wall
    clock, which must equal the event's UTC time, or for a converted local time
    its local wall clock, and then wall clock minus the stated UTC offset must
    equal the event's FILETIME
  - Defender DetectionHistory events: the locator's value (32-bit size, 32-bit
    type, data) holds the event's FILETIME: as its whole 8-byte data for the
    resource times, and inside the ThreatTracking value for its start time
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
import re
import struct
import sys

EPOCH = datetime.datetime(1601, 1, 1)


def check_usn_record(h, n, rel, o):
    """The bytes at the event's locator are the USN record the event describes."""
    loc, u, t = o["locator"], o["usn"], o["time"]
    bad = []
    h.seek(loc["file_offset"])
    rec = h.read(u["record_length"])
    if len(rec) < 8 or len(rec) != u["record_length"]:
        return ["event line %d: no whole USN record at %s:%d" % (n, rel, loc["file_offset"])]
    length, major, minor = struct.unpack_from("<IHH", rec, 0)
    if length != u["record_length"] or "%d.%d" % (major, minor) != u["record_version"]:
        bad.append("event line %d: record header %d/%d.%d differs" % (n, length, major, minor))
        return bad
    def ref(raw, wide):
        r = {"raw": ("0x%032x" if wide else "0x%016x") % raw}
        if raw >> 64 == 0:
            r = {"entry": raw & 0xFFFFFFFFFFFF, "sequence": (raw >> 48) & 0xFFFF, **r}
        return r
    if major == 2:
        fref, pref, usn, ft, reason, src, sec, attrs, nlen, noff = struct.unpack_from("<QQQQIIIIHH", rec, 8)
        wide = False
    elif major == 3:
        lo, hi, plo, phi = struct.unpack_from("<QQQQ", rec, 8)
        fref, pref = lo | hi << 64, plo | phi << 64
        usn, ft, reason, src, sec, attrs, nlen, noff = struct.unpack_from("<QQIIIIHH", rec, 40)
        wide = True
    else:
        lo, hi, plo, phi = struct.unpack_from("<QQQQ", rec, 8)
        fref, pref = lo | hi << 64, plo | phi << 64
        usn, reason, src, remaining, count, esize = struct.unpack_from("<QIIIHH", rec, 40)
        ext = [list(struct.unpack_from("<QQ", rec, 64 + 16 * i)) for i in range(count)]
        if u.get("ranges") != {"remaining_extents": remaining, "extents": ext}:
            bad.append("event line %d: V4 extents differ" % n)
        ft = None
    want = {
        "usn": usn, "loc_usn": usn,
        "reason_flags": "0x%08x" % reason, "source_info_flags": "0x%08x" % src,
        "file_reference": ref(fref, major != 2), "parent_reference": ref(pref, major != 2),
    }
    got = {
        "usn": u["usn"], "loc_usn": loc["usn"],
        "reason_flags": u["reason_flags"], "source_info_flags": u["source_info_flags"],
        "file_reference": u["file_reference"], "parent_reference": u["parent_reference"],
    }
    if ft is not None:
        want.update({"security_id": sec, "file_attribute_flags": "0x%08x" % attrs})
        got.update({"security_id": u["security_id"], "file_attribute_flags": u["file_attribute_flags"]})
        name = rec[noff:noff + nlen].decode("utf-16-le", "surrogatepass")
        if not u.get("file_name_escaped"):
            want["file_name"] = name
            got["file_name"] = u["file_name"]
        if t["status"] == "valid":
            want["filetime"], got["filetime"] = ft, t["filetime"]
        else:
            want["raw"], got["raw"] = str(ft), t.get("raw")
            if t["status"] != "invalid":
                bad.append("event line %d: V2/V3 time status %s" % (n, t["status"]))
    elif t["status"] != "missing":
        bad.append("event line %d: V4 record with a time" % n)
    for k in want:
        if want[k] != got[k]:
            bad.append("event line %d: %s at %s:%d is %r, event says %r" % (n, k, rel, loc["file_offset"], want[k], got[k]))
    return bad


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


def read_nk(h, off):
    h.seek(off)
    cell = h.read(80)
    if len(cell) < 80:
        return None
    size, sig, flags, lw = struct.unpack("<i2sHQ", cell[:16])
    if size >= 0 or sig != b"nk":
        return None
    name_len = struct.unpack("<H", cell[4 + 72:4 + 74])[0]
    raw = h.read(name_len)
    return lw, raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16-le", "replace")


def read_cell(h, off):
    h.seek(4096 + off)
    hdr = h.read(4)
    if len(hdr) < 4:
        return None
    size = struct.unpack("<i", hdr)[0]
    if size >= 0:
        return None
    return h.read(-size - 4)


def read_vk(h, off):
    """(name, data) of the allocated vk cell at file offset off, or None."""
    h.seek(off)
    cell = h.read(24)
    if len(cell) < 24:
        return None
    size, sig, name_len, dsize, doff, _typ, flags, _spare = struct.unpack("<i2sHIIIHH", cell)
    if size >= 0 or sig != b"vk":
        return None
    raw = h.read(name_len)
    name = raw.decode("latin-1") if flags & 1 else raw.decode("utf-16-le", "replace")
    if dsize & 0x80000000:
        data = struct.pack("<I", doff)[:dsize & 0x7FFFFFFF]
    elif dsize == 0:
        data = b""
    else:
        c = read_cell(h, doff)
        if c is None:
            return name, None
        if c[:2] == b"db" and dsize > 16344:
            count, lst = struct.unpack("<HI", c[2:8])
            segs = read_cell(h, lst)
            data = b""
            for i in range(count):
                seg = read_cell(h, struct.unpack("<I", segs[4 * i:4 * i + 4])[0])
                data += seg[:16344] if seg else b""
            data = data[:dsize]
        else:
            data = c[:dsize]
    return name, data


def time_in_data(t, data):
    raw = t.get("raw")
    if raw and raw.startswith("0x"):
        return struct.pack("<I", int(raw, 16)) in data
    if raw and raw.isdigit():
        v = int(raw)
        return (v < 2 ** 32 and struct.pack("<I", v) in data) or struct.pack("<Q", v) in data
    if raw:
        return raw.encode("utf-16-le") in data
    return struct.pack("<Q", t["filetime"]) in data


def check_artifact(o, h, n, f, problems, counts):
    loc, r, t = o["locator"], o["registry"], o["time"]
    et = r["event_type"]
    if loc.get("image") != "primary":
        counts["artifact_recovered_image_not_checked"] += 1
        return
    nk = read_nk(h, loc["key_file_offset"])
    klw = r["key_last_write"]
    if nk is None:
        problems.append("event line %d: no allocated nk cell at key_file_offset %d" % (n, loc["key_file_offset"]))
        return
    if nk[0] != (klw.get("filetime") if klw["status"] == "valid" else int(klw.get("raw") or nk[0])):
        problems.append("event line %d: nk last-write %d, key_last_write says %s" % (n, nk[0], klw.get("filetime")))
    if not r["key_path"].endswith(nk[1]):
        problems.append("event line %d: nk name %r is not the end of key_path %r" % (n, nk[1], r["key_path"]))
    if t["status"] != "valid":
        counts["artifact_time_not_valid_cell_checked"] += 1
    elif t["field"] == "key last-write time":
        if t["filetime"] != nk[0]:
            problems.append("event line %d: time is the key's last-write but nk says %d" % (n, nk[0]))
        counts["artifact_key_time_checked"] += 1
    if r.get("value_name") is None:
        if loc["file_offset"] != loc["key_file_offset"]:
            problems.append("event line %d: no value_name but file_offset is not the key's" % n)
        if t["status"] == "valid" and t["field"] != "key last-write time":
            problems.append("event line %d: %s time from a value, but no value_name" % (n, et))
        return
    vk = read_vk(h, loc["file_offset"])
    if vk is None:
        problems.append("event line %d: no allocated vk cell at %d" % (n, loc["file_offset"]))
        return
    if vk[0] != r["value_name"]:
        problems.append("event line %d: vk name %r, event says %r" % (n, vk[0], r["value_name"]))
    if vk[1] is None:
        problems.append("event line %d: vk data unreadable at %d" % (n, loc["file_offset"]))
        return
    if t["status"] == "valid" and t["field"] != "key last-write time":
        if not time_in_data(t, vk[1]):
            problems.append("event line %d: %s time %s not in the value's data" % (n, et, t.get("raw") or t["filetime"]))
        else:
            counts["artifact_time_in_value_data"] += 1
    counts["artifact_checked_against_primary_file"] += 1


TIME_POS = {"created": 0, "modified": 1, "entry_modified": 2, "accessed": 3}


def check_mft_event(h, o, f):
    """Read the event's record and attribute from the input file and compare."""
    probs = []
    rs = (f.get("mft") or {}).get("record_size") or 0
    loc, ev = o["locator"], o["event"]
    off = loc["file_offset"]
    if not rs or off % rs or off // rs != ev["record"]["entry"]:
        return ["$MFT locator offset %s is not record %s" % (off, ev["record"]["entry"])]
    h.seek(off)
    r = bytearray(h.read(rs))
    if len(r) < rs or r[:4] != b"FILE":
        return ["no FILE record at offset %d" % off]
    usa_off, usa_n = struct.unpack_from("<HH", r, 4)
    for i in range(1, usa_n):
        if i * 512 <= rs and usa_off + 2 * i + 2 <= rs:
            r[i * 512 - 2:i * 512] = r[usa_off + 2 * i:usa_off + 2 * i + 2]
    seq = struct.unpack_from("<H", r, 0x10)[0]
    base = struct.unpack_from("<Q", r, 0x20)[0]
    if seq != ev["record"]["sequence"]:
        probs.append("record sequence %d, event says %d" % (seq, ev["record"]["sequence"]))
    is_base = base == 0
    if is_base != ev["record"]["is_base"]:
        probs.append("record base reference disagrees with is_base")
    want = (ev["record"]["entry"], seq) if is_base else (base & 0xFFFFFFFFFFFF, base >> 48)
    if (loc["mft_entry"], loc["mft_sequence"]) != want:
        probs.append("locator %s-%s, record says %s-%s" % (loc["mft_entry"], loc["mft_sequence"], *want))
    typ = 0x10 if ev["attribute"] == "$STANDARD_INFORMATION" else 0x30
    a = struct.unpack_from("<H", r, 0x14)[0]
    while a + 8 <= rs:
        t, ln = struct.unpack_from("<II", r, a)
        if t == 0xFFFFFFFF or ln == 0:
            break
        if t == typ and r[a + 8] == 0 and struct.unpack_from("<H", r, a + 14)[0] == ev["attribute_instance"]:
            vo = a + struct.unpack_from("<H", r, a + 20)[0] + (8 if typ == 0x30 else 0)
            times = struct.unpack_from("<4Q", r, vo)
            tf = o["time"]
            got = tf["filetime"] if tf["status"] == "valid" else int(tf["raw"])
            for name in ev["timestamps"]:
                if times[TIME_POS[name]] != got:
                    probs.append("%s %s is %d in the record, event says %d" % (ev["attribute"], name, times[TIME_POS[name]], got))
            for name, pos in TIME_POS.items():
                if name not in ev["timestamps"] and times[pos] == got:
                    probs.append("%s %s has the event's value but is not in its timestamps" % (ev["attribute"], name))
            return probs
        a += ln
    probs.append("%s instance %d not found in record %d" % (ev["attribute"], ev["attribute_instance"], ev["record"]["entry"]))
    return probs


SHELL_ARTIFACTS = ("prefetch", "lnk", "jump_list", "recycle_bin")
UUID_TO_FILETIME = 5748192000000000


def event_ft(o):
    t = o["time"]
    if t["status"] == "valid":
        return t["filetime"]
    return int(t["raw"]) if t.get("raw", "").isdigit() else None


def fat_ft(b):
    """A FAT date then time (little-endian u16 each) as FILETIME ticks, or None."""
    date, time = struct.unpack("<HH", b)
    if date == 0:
        return None
    try:
        dt = datetime.datetime(1980 + (date >> 9), (date >> 5) & 15, date & 31,
                               time >> 11, (time >> 5) & 63, (time & 31) * 2)
    except ValueError:
        return None
    d = dt - EPOCH
    return (d.days * 86400 + d.seconds) * 10_000_000


def guid_bytes(text):
    """A GUID's 16 bytes as stored (first three groups little-endian)."""
    h = text.strip("{}").replace("-", "")
    b = bytes.fromhex(h)
    return b[3::-1] + b[5:3:-1] + b[7:5:-1] + b[8:]


def check_link(data, at, o, body, probs, counts=None):
    """A shortcut at `at` in `data`: header, tracker or shell item times."""
    kind = body["kind"]
    if data[at:at + 4] != b"\x4c\x00\x00\x00":
        probs.append("no shortcut header at offset %d" % at)
        return
    if kind == "target_times":
        hdr = dict(zip(("created", "accessed", "modified"), struct.unpack_from("<3Q", data, at + 28)))
        if o["time"]["status"] != "valid":
            if "times" not in body:
                # the one event of a link whose three times are all zero
                if any(hdr.values()):
                    probs.append("invalid target time but the header has %r" % hdr)
                return
            # a non-zero value that is not a usable FILETIME: its raw value
            ft = int(o["time"]["raw"])
        else:
            ft = o["time"]["filetime"]
        for name, v in hdr.items():
            if (name in body["times"]) != (v == ft):
                probs.append("header %s is %d, event %d with times %s" % (name, v, ft, body["times"]))
    elif kind in ("tracker_created", "destlist_tracker_created"):
        u = body["uuid"].replace("-", "")
        hi = int(u[12:16], 16)
        if hi >> 12 != 1:
            probs.append("uuid %s is not version 1" % body["uuid"])
            return
        ft = ((hi & 0xFFF) << 48 | int(u[8:12], 16) << 32 | int(u[0:8], 16)) - UUID_TO_FILETIME
        if ft != event_ft(o):
            probs.append("uuid time %d, event %s" % (ft, event_ft(o)))
        if kind == "tracker_created" and guid_bytes(body["uuid"]) not in data[at:]:
            probs.append("uuid %s not in the shortcut's bytes" % body["uuid"])
    elif kind == "shell_item_times":
        flags = struct.unpack_from("<I", data, at + 20)[0]
        if not flags & 1:
            probs.append("shell item event but the shortcut has no target ID list")
            return
        size = struct.unpack_from("<H", data, at + 76)[0]
        pos, end, idx = at + 78, at + 78 + size, 0
        want = o["locator"]["shell_item"]
        while pos + 2 <= end:
            n = struct.unpack_from("<H", data, pos)[0]
            if n < 2:
                break
            if idx == want:
                item = data[pos:pos + n]
                base = 10 if item[2] == 0x74 and item[6:10] == b"CFSF" else 0
                times = {"modified": fat_ft(item[base + 8:base + 12])}
                # The item's last two bytes give the offset of its first extension
                # block (libyal libfwsi); a 0xbeef0004 block of version 3 or later
                # holds the creation and access times at 8 and 12. When no such
                # block is where the item says (damaged items), WLP keeps the
                # decoder's reading, which this check cannot repeat: it then checks
                # the modification time only and counts the item.
                ext = struct.unpack_from("<H", item, n - 2)[0]
                checked = ("created", "accessed", "modified")
                if 14 <= ext and ext + 8 <= n:
                    bsize, bver = struct.unpack_from("<HH", item, ext)
                    ok = (bsize >= 22 and ext + bsize <= n and bver >= 3
                          and struct.unpack_from("<I", item, ext + 4)[0] == 0xBEEF0004)
                else:
                    ok = False
                if ok:
                    times["created"] = fat_ft(item[ext + 8:ext + 12])
                    times["accessed"] = fat_ft(item[ext + 12:ext + 16])
                elif any(t in body["times"] for t in ("created", "accessed")):
                    checked = ("modified",)
                    if counts is not None:
                        counts["shell_item_extension_block_not_at_recorded_offset"] += 1
                ft = event_ft(o)
                for name in checked:
                    if (name in body["times"]) != (times.get(name) == ft):
                        probs.append("shell item %d %s is %s, event %s with times %s" % (
                            idx, name, times.get(name), ft, body["times"]))
                return
            pos += n
            idx += 1
        probs.append("shell item %d not found" % want)
    else:
        probs.append("unknown link event kind %r" % kind)


def check_shell_event(h, o, f, counts):
    """Prefetch, LNK, jump list and Recycle Bin events, from the bytes."""
    probs = []
    a = o["source"]["artifact"]
    loc = o["locator"]
    body = o[a]
    kind = body["kind"]
    h.seek(0)
    data = h.read()
    if a == "prefetch":
        if body["compressed"]:
            counts["prefetch_compressed_not_read"] += 1
            return probs
        if data[4:8] != b"SCCA" or "file_offset" not in loc:
            probs.append("uncompressed Prefetch event without SCCA header or file offset")
            return probs
        v = struct.unpack_from("<Q", data, loc["file_offset"])[0]
        if v != event_ft(o):
            probs.append("Prefetch %s: %d at offset %d, event %s" % (kind, v, loc["file_offset"], event_ft(o)))
        if kind == "run":
            version = struct.unpack_from("<I", data, 0)[0]
            # file information starts at 84: last run time(s) at 36 (version 17) or 44
            first = 84 + (36 if version == 17 else 44)
            if loc["file_offset"] != first + 8 * body["run_slot"]:
                probs.append("run slot %d at offset %d, expected %d" % (body["run_slot"], loc["file_offset"], first + 8 * body["run_slot"]))
        counts["prefetch_read"] += 1
    elif a == "recycle_bin":
        if data[:8] in (b"\x01" + b"\x00" * 7, b"\x02" + b"\x00" * 7):
            version = data[0]
            v = struct.unpack_from("<Q", data, 16)[0]
            if version == 1:
                path = data[24:24 + 520].decode("utf-16-le", "replace").split("\x00")[0]
            else:
                n = struct.unpack_from("<I", data, 24)[0]
                path = data[28:28 + 2 * n].decode("utf-16-le", "replace").rstrip("\x00")
        else:
            rec = loc["file_offset"]
            v = struct.unpack_from("<Q", data, rec + 268)[0]
            path = data[rec + 280:rec + 800].decode("utf-16-le", "replace").split("\x00")[0]
        if v != event_ft(o):
            probs.append("deletion time %d, event %s" % (v, event_ft(o)))
        if path != body["original_path"]:
            probs.append("original path %r, event %r" % (path, body["original_path"]))
        counts["recycle_bin_read"] += 1
    elif a == "lnk":
        check_link(data, 0, o, body, probs, counts)
        counts["lnk_read"] += 1
    elif a == "jump_list":
        if kind == "destlist_entry" or "stream" in loc:
            counts["jump_list_in_compound_file_not_read"] += 1
            return probs
        link = dict(body["link"], kind=kind)
        check_link(data, loc["file_offset"], o, link, probs, counts)
        counts["jump_list_custom_read"] += 1
    return probs


TEXT_LOG_ARTIFACTS = ("pca", "setupapi", "firewall_log", "powershell_transcript")
LOG_ARTIFACTS = TEXT_LOG_ARTIFACTS + ("defender_detection",)
_text_cache = {}


def _decode_lines(data):
    """[(byte offset, text)] per line, written here without WLP's reader."""
    if data[:3] == b"\xef\xbb\xbf":
        enc, start, unit = "utf-8", 3, 1
    elif data[:2] == b"\xff\xfe":
        enc, start, unit = "utf-16-le", 2, 2
    elif len(data) >= 4 and data[1] == 0 and data[3] == 0:
        enc, start, unit = "utf-16-le", 0, 2
    else:
        enc, start, unit = "utf-8", 0, 1
    nl = b"\n" if unit == 1 else b"\n\x00"
    out, pos = [], start
    while pos < len(data):
        i = data.find(nl, pos)
        while unit == 2 and i != -1 and (i - start) % 2:
            i = data.find(nl, i + 1)
        end = len(data) if i == -1 else i
        out.append((pos, data[pos:end].decode(enc, "replace").rstrip("\r")))
        pos = end + len(nl)
    return out


def _civil_filetime(y, mo, d, h, mi, sec, ticks):
    days = (datetime.date(y, mo, d) - datetime.date(1601, 1, 1)).days
    return ((days * 86400 + h * 3600 + mi * 60 + sec) * 10_000_000) + ticks


def _wall(text):
    """'2005-04-11T08:05:57.0000000' (WLP's wall clock or UTC text) as FILETIME ticks."""
    m = re.fullmatch(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)\.(\d{7})Z?", text)
    if not m:
        return None
    g = [int(x) for x in m.groups()]
    return _civil_filetime(*g)


def _raw_wall(raw):
    """The digits of a time as written: YYYY MM DD hh mm ss [fraction]."""
    digits = re.findall(r"\d+", raw)
    if len(digits) == 1 and len(digits[0]) == 14:
        d = digits[0]
        digits = [d[0:4], d[4:6], d[6:8], d[8:10], d[10:12], d[12:14]]
    if len(digits) not in (6, 7):
        return None
    frac = digits[6] if len(digits) == 7 else ""
    g = [int(x) for x in digits[:6]]
    try:
        return _civil_filetime(*g, int((frac + "0000000")[:7]))
    except ValueError:
        return None


# --- ETL (src/etl): an independent re-read of each record ---------------------
# Layouts: Microsoft's TRACE_LOGFILE_HEADER, EVENT_TRACE_HEADER and EVENT_HEADER
# pages, the buffer and compact headers as dissect.etl and etl-parser read them;
# compressed buffers with [MS-XCA] 2.4 (Plain LZ77), written here from the
# specification's pseudocode, not from WLP's Rust.

def xca_plain_lz77(src, out_len):
    out = bytearray()
    i = 0
    flags = 0
    nflags = 0
    half = None
    while len(out) < out_len:
        if nflags == 0:
            if i + 4 > len(src):
                break
            flags = struct.unpack_from("<I", src, i)[0]
            i += 4
            nflags = 32
        nflags -= 1
        if not flags & (1 << nflags):
            if i >= len(src):
                break
            out.append(src[i])
            i += 1
            continue
        if i + 2 > len(src):
            break
        md = struct.unpack_from("<H", src, i)[0]
        i += 2
        length, offset = md & 7, (md >> 3) + 1
        if length == 7:
            if half is None:
                length = src[i] & 15
                half = i
                i += 1
            else:
                length = src[half] >> 4
                half = None
            if length == 15:
                length = src[i]
                i += 1
                if length == 255:
                    length = struct.unpack_from("<H", src, i)[0]
                    i += 2
                    if length == 0:
                        length = struct.unpack_from("<I", src, i)[0]
                        i += 4
                    length -= 15 + 7
                length += 15
            length += 7
        length += 3
        if offset > len(out):
            raise ValueError("match before the start of the output")
        for _ in range(length):
            out.append(out[-offset])
    return bytes(out[:out_len])


ETL_HEADER_TYPES = {1: "system", 2: "system", 3: "compact_system", 4: "compact_system", 0x10: "perfinfo",
                    0x11: "perfinfo", 0x12: "event_header", 0x13: "event_header", 0x0A: "classic",
                    0x14: "classic", 0x0B: "instance", 0x15: "instance"}


def etl_guid(b):
    a, b2, c = struct.unpack_from("<IHH", b, 0)
    d = b[8:16]
    return "{%08X-%04X-%04X-%s-%s}" % (a, b2, c, d[:2].hex().upper(), d[2:].hex().upper())


def etl_file_info(h):
    """The clock of an ETL file from its first record (TRACE_LOGFILE_HEADER)."""
    h.seek(0)
    b = h.read(0x48 + 0x400)
    rec = b[0x48:]
    ptr = 8 if rec[2] == 2 else 4
    raw = struct.unpack_from("<Q", rec, 16)[0]
    p = rec[0x20:]
    after_tz = 0x38 + 2 * ptr + 0xB0
    start = struct.unpack_from("<Q", p, after_tz + 0x10)[0]
    freq = struct.unpack_from("<Q", p, after_tz + 8)[0]
    clock = struct.unpack_from("<I", p, after_tz + 0x18)[0]
    mhz = struct.unpack_from("<I", p, 0x34)[0]
    end = struct.unpack_from("<Q", p, 0x10)[0]
    f = {1: freq, 2: 10**7, 3: mhz * 10**6}.get(clock)
    return {"raw": raw, "start": start, "end": end, "freq": f, "pid": struct.unpack_from("<I", rec, 12)[0]}


def check_etl_event(h, o, f, cache):
    probs = []
    loc, b, t = o["locator"], o["etl"], o["time"]
    info = cache.get(("info", f["relative_path"]))
    if info is None:
        info = cache[("info", f["relative_path"])] = etl_file_info(h)
    h.seek(loc["buffer_offset"])
    bh = h.read(0x48)
    if len(bh) < 0x48:
        return ["no buffer header at %d" % loc["buffer_offset"]]
    size, filled, bflags = struct.unpack_from("<I", bh, 0)[0], struct.unpack_from("<I", bh, 0x30)[0], struct.unpack_from("<H", bh, 0x34)[0]
    compressed = bool(bflags & 0x40)
    if compressed != bool(loc.get("compressed")):
        probs.append("buffer compression flag differs from the locator")
    if not 0x48 <= loc["record_offset"] < max(filled, 0x49):
        probs.append("record offset %d is outside the buffer's %d bytes" % (loc["record_offset"], filled))
        return probs
    if compressed:
        key = ("buf", f["relative_path"], loc["buffer_offset"])
        data = cache.get(key)
        if data is None:
            cache.clear_buffers()
            data = cache[key] = xca_plain_lz77(h.read(size - 0x48), filled - 0x48)
        rec = data[loc["record_offset"] - 0x48:]
        if "file_offset" in loc:
            probs.append("a record in a compressed buffer has a file offset")
    else:
        if loc.get("file_offset") != loc["buffer_offset"] + loc["record_offset"]:
            probs.append("file offset is not the buffer offset plus the record offset")
        h.seek(loc["buffer_offset"] + loc["record_offset"])
        rec = h.read(0x50)
    if len(rec) < 8:
        return probs + ["record runs past the buffer"]
    marker = struct.unpack_from("<I", rec, 0)[0]
    if marker >> 24 == 0xC0:
        rt = ETL_HEADER_TYPES.get((marker >> 16) & 0xFF)
        if rt is None:
            return probs + ["no record header at the locator (marker 0x%08X)" % marker]
        if rt == "perfinfo":
            raw, pid, tid = struct.unpack_from("<Q", rec, 8)[0], None, None
        else:
            tid, pid, raw = struct.unpack_from("<IIQ", rec, 8)
        if rt in ("event_header", "classic", "instance") and b.get("provider_guid") != etl_guid(rec[0x18:0x28]):
            probs.append("provider GUID differs from the record")
        if rt == "event_header":
            eid, ver, ch, lvl, op, task = struct.unpack_from("<HBBBBH", rec, 0x28)
            for k, v in (("event_id", eid), ("version", ver), ("channel", ch), ("level", lvl), ("opcode", op), ("task", task)):
                if b.get(k) != v:
                    probs.append("%s %r, record says %d" % (k, b.get(k), v))
        elif rt in ("system", "compact_system", "perfinfo"):
            hook = struct.unpack_from("<H", rec, 6)[0]
            if b["kind"] not in ("trace_start", "trace_end") and (b.get("opcode") != hook & 0xFF or b.get("version") != marker & 0xFFFF):
                probs.append("hook id or version differs from the record")
    elif marker >> 28 == 9:
        return probs  # WPP message: its optional fields are not re-read here
    else:
        return probs + ["no record header at the locator (marker 0x%08X)" % marker]
    if b.get("record_type") != rt:
        probs.append("record type %r, header says %r" % (b.get("record_type"), rt))
    if b.get("raw_timestamp") != raw:
        probs.append("raw timestamp %r, record says %d" % (b.get("raw_timestamp"), raw))
    if pid is not None and b.get("process_id") != pid or tid is not None and b.get("thread_id") != tid:
        probs.append("process or thread id differs from the record")
    if b["kind"] == "trace_start":
        want = info["start"]
    elif b["kind"] == "trace_end":
        want = info["end"]
    elif info["freq"]:
        want = info["start"] + ((raw - info["raw"]) * 10**7) // info["freq"]
    else:
        want = None
    if t["status"] == "valid" and t["filetime"] != want:
        probs.append("time %s, the clock gives %s" % (t["filetime"], want))
    if t["status"] != "valid" and want:
        probs.append("time %s but the clock gives %s" % (t["status"], want))
    return probs


class EtlCache(dict):
    def clear_buffers(self):
        for k in [k for k in self if k[0] == "buf"]:
            del self[k]


def check_log_event(h, o, f):
    a = o["source"]["artifact"]
    loc, t = o["locator"], o["time"]
    probs = []
    if a == "defender_detection":
        h.seek(loc["file_offset"])
        hdr = h.read(8)
        if len(hdr) < 8:
            return ["no Defender value at offset %d" % loc["file_offset"]]
        size, _typ = struct.unpack("<II", hdr)
        data = h.read(size)
        if t["status"] != "valid":
            return probs
        ft = struct.pack("<Q", t["filetime"])
        if o["defender_detection"]["kind"] == "tracking_start":
            if ft not in data:
                probs.append("FILETIME %d not in the ThreatTracking value at %d" % (t["filetime"], loc["file_offset"]))
        elif size != 8 or data != ft:
            probs.append("value at %d is not the 8-byte FILETIME %d" % (loc["file_offset"], t["filetime"]))
        return probs
    key = o["source"]["source_id"]
    if key not in _text_cache:
        h.seek(0)
        _text_cache[key] = _decode_lines(h.read())
    lines = _text_cache[key]
    n = loc.get("line")
    if not n or n > len(lines):
        return ["line %r is not in the file" % n]
    off, text = lines[n - 1]
    if off != loc["file_offset"]:
        probs.append("line %d starts at byte %d, locator says %d" % (n, off, loc["file_offset"]))
    raw = t.get("raw")
    if raw is None:
        return probs
    if raw not in text:
        probs.append("time as written %r is not on line %d" % (raw, n))
    if t["status"] == "valid":
        w = _raw_wall(raw)
        if t.get("local"):
            lw = _wall(t["local"]["wall_clock"])
            m = re.fullmatch(r"([+-])(\d\d):(\d\d)", t["local"]["utc_offset"])
            if w != lw:
                probs.append("wall clock %s does not match %r" % (t["local"]["wall_clock"], raw))
            if lw is None or not m:
                probs.append("unreadable local time")
            else:
                sign = 1 if m.group(1) == "+" else -1
                bias = sign * (int(m.group(2)) * 3600 + int(m.group(3)) * 60) * 10_000_000
                if lw - bias != t["filetime"]:
                    probs.append("local %s %s is not FILETIME %d" % (t["local"]["wall_clock"], t["local"]["utc_offset"], t["filetime"]))
        elif w != t["filetime"]:
            probs.append("UTC time as written %r is not FILETIME %d" % (raw, t["filetime"]))
    elif t["status"] == "local":
        if t.get("value") is not None or t.get("filetime") is not None:
            probs.append("a local time that was not converted carries a UTC value")
    return probs


SRUM_OLE_EPOCH = 109205 * 864000000000   # 1899-12-30 as FILETIME ticks
SRUM_FILETIME_EVENTS = {
    "network_connectivity": ("ConnectStartTime",),
    "energy_usage": ("EventTimestamp",),
    "energy_usage_long_term": ("EventTimestamp",),
    "app_timeline": ("EndTime",),
    "vfu": ("StartTime", "EndTime"),
}


def srum_ole_ticks(value):
    """.NET's DateTime.FromOADate (DoubleDateToTicks): round to the
    millisecond, with the fix-up for negative dates; None where .NET throws
    or the date is zero (unset)."""
    if value == 0 or not (-657435.0 < value < 2958466.0):
        return None
    millis = int(value * 86400000 + (0.5 if value >= 0 else -0.5))
    if millis < 0:
        millis -= -((-millis) % 86400000) * 2
    t = millis * 10000 + SRUM_OLE_EPOCH
    return t if t >= 0 else None


def check_srum_event(h, o, f):
    """A SRUM event against its file and its own body: the locator names a
    leaf page inside the ESE database, and the event time is the row's OLE
    TimeStamp rounded as .NET does or the FILETIME column the event names.
    The values themselves are compared with dissect.esedb and Plaso
    (tools/srum-eval)."""
    probs = []
    loc, b, t = o["locator"], o["srum"], o["time"]
    if b.get("table") != loc.get("table"):
        probs.append("body table differs from the locator")
    h.seek(4)
    if h.read(4) != b"\xef\xcd\xab\x89":
        probs.append("%s has no ESE header" % f["relative_path"])
        return probs
    h.seek(236)
    ps = struct.unpack("<I", h.read(4))[0]
    h.seek((loc["page"] + 1) * ps + 36)
    fl = h.read(4)
    if len(fl) < 4 or not struct.unpack("<I", fl)[0] & 2:
        probs.append("locator page %d is not a leaf page" % loc["page"])
    if b["event"] == "recorded":
        rec = b["recorded"]
        if t["status"] == "valid":
            if srum_ole_ticks(float(t["raw"])) != t["filetime"] or rec.get("ole_date") != float(t["raw"]):
                probs.append("TimeStamp %s is not FILETIME %s" % (t.get("raw"), t.get("filetime")))
            if rec.get("utc") != t["value"]:
                probs.append("recorded.utc differs from the event time")
        elif t["status"] == "invalid" and srum_ole_ticks(float(t["raw"])) is not None and t["filetime"] is None:
            probs.append("TimeStamp %s is valid but the event says invalid" % t["raw"])
    else:
        if b["event"] not in SRUM_FILETIME_EVENTS.get(b["kind"], ()):
            probs.append("event %s is not a FILETIME column of %s" % (b["event"], b["kind"]))
        col = b["columns"].get(b["event"])
        if t["status"] != "valid" or col != t["filetime"]:
            probs.append("%s column %r is not the event time %r" % (b["event"], col, t.get("filetime")))
        elif b["columns"].get(b["event"] + "_utc") != t["value"]:
            probs.append("%s_utc differs from the event time" % b["event"])
    return probs


WEBCACHE_NEVER = 0x7FFFFFFFFFFFFFFF


def check_webcache_event(h, o, f):
    """A WebCache event against its file and its own body: the file is an ESE
    database, the locator names a leaf page in it, and the event time is the
    FILETIME column the event names, neither 0 (unset) nor
    0x7FFFFFFFFFFFFFFF (never). A record with no set time gives one event
    with a missing time, and then the body must hold no set time either. The
    values themselves are compared with dissect.esedb and Plaso
    (tools/winact-eval)."""
    probs = []
    loc, b, t = o["locator"], o["webcache"], o["time"]
    if b.get("table") != loc.get("table"):
        probs.append("body table differs from the locator")
    h.seek(4)
    if h.read(4) != b"\xef\xcd\xab\x89":
        return probs + ["%s has no ESE header" % f["relative_path"]]
    h.seek(236)
    ps = struct.unpack("<I", h.read(4))[0]
    h.seek((loc["page"] + 1) * ps + 36)
    fl = h.read(4)
    if len(fl) < 4 or not struct.unpack("<I", fl)[0] & 2:
        probs.append("locator page %d is not a leaf page" % loc["page"])
    cols = b["columns"]
    if t["status"] == "missing":
        if b.get("event") is not None:
            probs.append("missing-time event names column %s" % b["event"])
        for k, v in cols.items():
            if k.endswith("_utc") and v not in ("unset", "never") and not str(v).startswith("invalid"):
                probs.append("missing-time event but %s is set" % k)
        return probs
    v = cols.get(b["event"])
    if t["status"] != "valid" or v != t["filetime"] or v in (0, WEBCACHE_NEVER):
        probs.append("%s column %r is not the event time %r" % (b["event"], v, t.get("filetime")))
    elif cols.get(b["event"] + "_utc") != t["value"]:
        probs.append("%s_utc differs from the event time" % b["event"])
    fld = t.get("field") or ""
    if not (fld.startswith("WebCache ") and fld.endswith(" " + b["event"])):
        probs.append("time field %r does not name %s" % (t.get("field"), b["event"]))
    return probs


PST_TIME_FIELDS = {
    "submitted": "PidTagClientSubmitTime", "delivered": "PidTagMessageDeliveryTime",
    "created": "PidTagCreationTime", "modified": "PidTagLastModificationTime",
    "appointment_start": "PidLidAppointmentStartWhole", "appointment_end": "PidLidAppointmentEndWhole",
    "no_time": "none",
}


def check_pst_event(h, o, f):
    """An Outlook PST/OST event against its file and its own body: the file
    is a store ([MS-PST] 2.2.2.6 dwMagic !BDN), the node is a normal message
    (NID type 0x04, section 2.2.2.1), the event kind names the property its
    time came from, and the time is the one the body lists under that
    property. The values are compared with libpff and libpst (tools/pst-eval)."""
    probs = []
    loc, b, t = o["locator"], o["outlook_pst"], o["time"]
    h.seek(0)
    if h.read(4) != b"!BDN":
        return ["%s has no PST header" % f["relative_path"]]
    if b.get("node_id") != loc.get("node_id"):
        probs.append("body node_id differs from the locator")
    nid = int(loc["node_id"], 16)
    if nid & 0x1F != 0x04:
        probs.append("node %s is not a normal message (NID type 0x%02X)" % (loc["node_id"], nid & 0x1F))
    # The parent is what the node B-tree records; in a damaged store it may
    # not be a folder, and then no folder path may be given for it.
    if (b.get("folder") is not None and b.get("folder_node_id") is not None
            and int(b["folder_node_id"], 16) & 0x1F not in (0x02, 0x03)):
        probs.append("folder path given for %s, which is not a folder NID" % b["folder_node_id"])
    field = PST_TIME_FIELDS.get(b["kind"])
    if field is None or t.get("field") != field:
        probs.append("kind %s with time field %s" % (b["kind"], t.get("field")))
    elif b["kind"] == "no_time":
        if t["status"] != "missing":
            probs.append("no_time event with a time")
        for k in ("submitted", "delivered", "created", "modified"):
            if b["times"].get(PST_TIME_FIELDS[k]) is not None:
                probs.append("no_time event but the body has %s" % PST_TIME_FIELDS[k])
    elif t["status"] == "valid" and b["times"].get(field) != t["value"]:
        probs.append("%s in the body is %r, the event time %r" % (field, b["times"].get(field), t["value"]))
    elif t["status"] != "valid" and b["times"].get(field) is None:
        probs.append("%s event with no %s in the body" % (b["kind"], field))
    if b["attachment_count"] != len(b["attachments"]) + b["attachments_not_listed"]:
        probs.append("attachment count does not add up")
    if b["recipient_count"] != len(b["recipients"]) + b["recipients_not_listed"]:
        probs.append("recipient count does not add up")
    return probs


BROWSER_ARTIFACTS = ("chromium_history", "chromium_cookies", "chromium_autofill", "chromium_extension_activity",
                     "firefox_places", "firefox_cookies", "firefox_downloads",
                     "windows_timeline", "windows_push_notifications")
# Windows' own SQLite databases name the time column in the event's field
# ("Timeline Activity StartTime"): the Timeline keeps Unix seconds, the
# notification table FILETIMEs and the handler table SQLite UTC text
# (CURRENT_TIMESTAMP, "YYYY-MM-DD HH:MM:SS"). The values are compared with
# Plaso and dissect (tools/winact-eval).
WINDOWS_SQLITE = ("windows_timeline", "windows_push_notifications")
WEBKIT_DIFF = 11644473600 * 10**7   # 1601 to 1970 in FILETIME ticks
# (artifact, kind) -> the column the time is in. The encoding is the browser's:
# Chromium base::Time is microseconds since 1601 (sql/statement.cc ColumnTime),
# except time_t seconds in downloads before schema 27 and in autofill
# (download_database.cc, autocomplete_table.cc); Firefox PRTime is
# microseconds since 1970, cookie expiry is seconds before cookies schema 16
# and milliseconds from it (CookiePersistentStorage.cpp), and the download
# metaData endTime is milliseconds (DownloadHistory.sys.mjs).
BROWSER_TIME_COLUMN = {
    ("chromium_history", "page_visited"): "visit_time",
    ("chromium_history", "download_started"): "start_time",
    ("chromium_history", "download_finished"): "end_time",
    ("chromium_history", "download_last_accessed"): "last_access_time",
    ("chromium_cookies", "cookie_created"): "creation_utc",
    ("chromium_cookies", "cookie_last_accessed"): "last_access_utc",
    ("chromium_cookies", "cookie_expires"): "expires_utc",
    ("chromium_cookies", "cookie_last_updated"): "last_update_utc",
    ("chromium_autofill", "autofill_created"): "date_created",
    ("chromium_autofill", "autofill_last_used"): "date_last_used",
    ("chromium_extension_activity", "extension_activity"): "time",
    ("firefox_places", "page_visited"): "visit_date",
    ("firefox_places", "bookmark_added"): "dateAdded",
    ("firefox_places", "bookmark_modified"): "lastModified",
    ("firefox_places", "bookmark_annotation_added"): "dateAdded",
    ("firefox_places", "bookmark_annotation_modified"): "lastModified",
    ("firefox_places", "bookmark_removed"): "dateRemoved",
    ("firefox_places", "download_started"): "dateAdded",
    ("firefox_places", "download_finished"): None,  # metaData endTime, below
    ("firefox_cookies", "cookie_created"): "creationTime",
    ("firefox_cookies", "cookie_last_accessed"): "lastAccessed",
    ("firefox_cookies", "cookie_expires"): "expiry",
    ("firefox_cookies", "cookie_last_updated"): "updateTime",
    ("firefox_downloads", "download_started"): "startTime",
    ("firefox_downloads", "download_finished"): "endTime",
}


class BrowserDb:
    """One database as Python's own SQLite reads it: the file alone
    (immutable, read-only) and, when a -wal or -journal is beside it, a copy
    with the sidecar that SQLite recovers or rolls back on open."""

    def __init__(self, path, tmp):
        import shutil
        import sqlite3
        from urllib.request import pathname2url
        self.file = sqlite3.connect("file:%s?immutable=1" % pathname2url(os.path.abspath(path)), uri=True)
        self.cur = None
        for suf in ("-wal", "-journal"):
            if os.path.exists(path + suf) and os.path.getsize(path + suf) > 0:
                d = os.path.join(tmp, str(len(os.listdir(tmp))))
                os.makedirs(d)
                c = os.path.join(d, "db")
                shutil.copyfile(path, c)
                shutil.copyfile(path + suf, c + suf)
                self.cur = sqlite3.connect(c)
                break
        self.uv = self.file.execute("PRAGMA user_version").fetchone()[0]

    def row(self, view, table, rowid):
        import sqlite3
        con = self.file if view in ("file", "file_superseded_by_wal", "file_uncommitted") or self.cur is None else self.cur
        try:
            c = con.execute('SELECT * FROM "%s" WHERE rowid = ?' % table.replace('"', '""'), (rowid,))
        except sqlite3.OperationalError:
            if con is self.file:
                return None   # the table exists only in the WAL
            raise
        r = c.fetchone()
        return None if r is None else dict(zip([d[0] for d in c.description], r))

    def con(self, view):
        return self.file if view in ("file", "file_superseded_by_wal", "file_uncommitted") or self.cur is None else self.cur


def browser_ticks(a, kind, col, v, db, table_cols):
    if not isinstance(v, int) or isinstance(v, bool):
        return None
    if a.startswith("chromium_"):
        seconds = a == "chromium_autofill" or (a == "chromium_history" and kind.startswith("download_") and "full_path" in table_cols)
        return v * 10**7 + WEBKIT_DIFF if seconds else v * 10
    if kind == "cookie_expires":
        return v * 10**4 + WEBKIT_DIFF if db.uv >= 16 else v * 10**7 + WEBKIT_DIFF
    return v * 10 + WEBKIT_DIFF


def check_browser_event(o, f, inp, dbs, tmp):
    """The record is in the database (the view the event names, as Python's
    SQLite reads it) and its time column holds the event's time."""
    a = o["source"]["artifact"]
    b = o[a]
    loc = o["locator"]
    p = os.path.join(inp, *f["relative_path"].split("/"))
    if p not in dbs:
        dbs[p] = BrowserDb(p, tmp)
    db = dbs[p]
    view = loc.get("view")
    if view != b.get("sqlite_view"):
        return ["locator view %r, body sqlite_view %r" % (view, b.get("sqlite_view"))]
    row = db.row(view, loc["table"], loc["rowid"])
    if row is None:
        return ["no %s row %s in the %s view of %s" % (loc["table"], loc["rowid"], view, f["relative_path"])]
    probs = []
    if view in ("file_and_wal", "file_and_journal") and db.row("file", loc["table"], loc["rowid"]) is None:
        probs.append("view %s but the file alone has no %s row %s" % (view, loc["table"], loc["rowid"]))
    if view in ("wal", "journal_rollback") and not b.get("changed_between_views") \
            and db.row("file", loc["table"], loc["rowid"]) is not None:
        probs.append("view %s (not changed) but the file alone has %s row %s" % (view, loc["table"], loc["rowid"]))
    t = o["time"]
    if t["status"] != "valid":
        return probs
    kind = b["kind"]
    col = t.get("field", "").split()[-1] if a in WINDOWS_SQLITE else BROWSER_TIME_COLUMN.get((a, kind), "?")
    if a in WINDOWS_SQLITE:
        if col not in row:
            return probs + ["%s row has no column %s" % (loc["table"], col)]
        v = row[col]
        if a == "windows_timeline":
            want = v * 10**7 + WEBKIT_DIFF if isinstance(v, int) else None
        elif isinstance(v, str):
            import datetime
            try:
                d = datetime.datetime.fromisoformat(v.replace(" ", "T"))
                epoch = datetime.datetime(1601, 1, 1)
                want = ((d.replace(tzinfo=None) - epoch) // datetime.timedelta(microseconds=1)) * 10
            except ValueError:
                want = None
            if t.get("raw") != v:
                probs.append("%s.%s is %r, the event raw %r" % (loc["table"], col, v, t.get("raw")))
        else:
            want = v if isinstance(v, int) else None
        if b.get(col) != v:
            probs.append("body %s %r differs from the row's %r" % (col, b.get(col), v))
    elif col is None:
        # Firefox download end: the metaData annotation of the same page
        r = db.con(view).execute(
            "SELECT m.content FROM moz_annos m JOIN moz_anno_attributes n ON n.id = m.anno_attribute_id "
            "WHERE n.name = 'downloads/metaData' AND m.place_id = ?", (row["place_id"],)).fetchone()
        end = json.loads(r[0]).get("endTime") if r else None
        want = end * 10**4 + WEBKIT_DIFF if isinstance(end, int) else None
    elif col not in row:
        return probs + ["%s row has no column %s" % (loc["table"], col)]
    else:
        want = browser_ticks(a, kind, col, row[col], db, row.keys())
    if want != t["filetime"]:
        probs.append("%s.%s gives %s, event says %s" % (loc["table"], col, want, t["filetime"]))
    return probs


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
    shell_counts = collections.Counter()
    log_counts = collections.Counter()
    srum_counts = collections.Counter()
    etl_counts = collections.Counter()
    etl_cache = EtlCache()
    pst_counts = collections.Counter()
    webcache_counts = collections.Counter()
    browser_counts = collections.Counter()
    import tempfile
    browser_tmp = tempfile.mkdtemp(prefix="wlp-verify-sqlite-")
    browser_dbs = {}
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
            if s.get("artifact") in BROWSER_ARTIFACTS:
                problems.extend("event line %d: %s" % (n, x) for x in check_browser_event(o, f, inp, browser_dbs, browser_tmp))
                browser_counts[s["artifact"]] += 1
                h = None
            elif sid not in handles:
                handles[sid] = open(p, "rb")
            h = handles.get(sid)
            if s.get("artifact") in BROWSER_ARTIFACTS:
                pass
            elif s.get("artifact") == "registry_hive" and o["registry"]["event_type"] != "key_last_write":
                check_artifact(o, h, n, f, problems, reg_counts)
            elif s.get("artifact") == "registry_hive":
                check_key(o, h, n, f, problems, reg_counts)
            elif s.get("artifact") == "mft":
                problems.extend("event line %d: %s" % (n, p) for p in check_mft_event(h, o, f))
            elif s.get("artifact") == "usn":
                problems.extend(check_usn_record(h, n, f["relative_path"], o))
            elif s.get("artifact") in SHELL_ARTIFACTS:
                problems.extend("event line %d: %s" % (n, p) for p in check_shell_event(h, o, f, shell_counts))
            elif s.get("artifact") in LOG_ARTIFACTS:
                problems.extend("event line %d: %s" % (n, p) for p in check_log_event(h, o, f))
                log_counts[s["artifact"]] += 1
            elif s.get("artifact") == "srum":
                problems.extend("event line %d: %s" % (n, p) for p in check_srum_event(h, o, f))
                srum_counts[o["srum"]["kind"]] += 1
            elif s.get("artifact") == "etl":
                problems.extend("event line %d: %s" % (n, p) for p in check_etl_event(h, o, f, etl_cache))
                etl_counts[o["etl"]["kind"]] += 1
            elif s.get("artifact") == "webcache":
                problems.extend("event line %d: %s" % (n, p) for p in check_webcache_event(h, o, f))
                webcache_counts[o["webcache"]["record"]] += 1
            elif s.get("artifact") == "outlook_pst":
                problems.extend("event line %d: %s" % (n, p) for p in check_pst_event(h, o, f))
                pst_counts[o["outlook_pst"]["kind"]] += 1
            else:
                h.seek(loc["file_offset"])
                hdr = h.read(24)
                if len(hdr) < 24 or hdr[:4] != b"**\x00\x00":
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
            for tk in ("time", "written_time"):
                if tk not in o and s.get("artifact") in ("mft", "usn", "registry_hive", "srum", "outlook_pst", "etl", "webcache") + SHELL_ARTIFACTS + LOG_ARTIFACTS + BROWSER_ARTIFACTS:
                    continue
                t = o[tk]
                if t["status"] == "valid":
                    if t["value"] != ft_text(t["filetime"]):
                        problems.append("event line %d: %s text %s != %s" % (n, tk, t["value"], ft_text(t["filetime"])))
                elif t["status"] in ("missing", "invalid", "local"):
                    if t.get("value") is not None or t.get("filetime") is not None:
                        problems.append("event line %d: %s %s but has a value" % (n, tk, t["status"]))
                else:
                    problems.append("event line %d: bad time status" % n)
            key = (0, o["time"]["filetime"]) if o["time"]["status"] == "valid" else (1, 0)
            # the new artifacts break ties by the event's index in its file
            tie = loc["item"] if s.get("artifact") in SHELL_ARTIFACTS + LOG_ARTIFACTS + BROWSER_ARTIFACTS + ("srum", "outlook_pst", "etl", "webcache") else loc["file_offset"]
            key = key + (s["relative_path"].encode("utf-8"), tie)
            if prev is not None and key < prev:
                problems.append("event line %d: out of order" % n)
            prev = key
    for h in handles.values():
        h.close()
    for db in browser_dbs.values():
        db.file.close()
        if db.cur is not None:
            db.cur.close()
    import shutil
    shutil.rmtree(browser_tmp, ignore_errors=True)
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
        "artifact_events": dict(sorted(shell_counts.items())),
        "log_events_read_back": dict(sorted(log_counts.items())),
        "srum_events_read_back": dict(sorted(srum_counts.items())),
        "etl_events_read_back": dict(sorted(etl_counts.items())),
        "browser_events_read_back": dict(sorted(browser_counts.items())),
        "outlook_pst_events_read_back": dict(sorted(pst_counts.items())),
        "webcache_events_read_back": dict(sorted(webcache_counts.items())),
        "problems": problems[:50],
        "problem_count": len(problems),
    }
    print(json.dumps(summary, indent=1))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
