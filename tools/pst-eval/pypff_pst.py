#!/usr/bin/env python3
"""Independent reference for WLP's Outlook PST/OST reader: libpff (pypff).

    python3 -I tools/pst-eval/pypff_pst.py <file.pst|file.ost>  > reference.jsonl

Writes one JSON line per message (libpff's folder tree: every sub-message of
every folder, then the store's orphan items), with the same properties WLP
reads, so tools/pst-eval/compare.py can compare them field by field:

- node_id: the item's descriptor identifier (the NBT node ID, [MS-PST]
  2.2.2.7.7.4), as 0x%08X.
- folder: the folder names from below the root folder, joined with "/".
- props: the message's own properties WLP reads, by property ID (hex).
  PtypTime values are the raw FILETIME integer.
- appointment_start / appointment_end / location: the named properties
  PidLidAppointmentStartWhole, PidLidAppointmentEndWhole and PidLidLocation
  of PSETID_Appointment, resolved here through the store's name-to-ID map
  (property 0x0002 GUID stream and 0x0003 entry stream, [MS-PST] 2.4.7),
  decoded by this script from the bytes pypff returns, not through WLP.
- attachments: each attachment's properties; recipients: each recipient's.

libpff is LGPL-3.0; it is a test reference only and is never linked into WLP.
"""

import json
import struct
import sys

import pypff

MESSAGE_PROPS = [0x001A, 0x0037, 0x0039, 0x0042, 0x0C1A, 0x0C1F, 0x0E02, 0x0E03, 0x0E04,
                 0x0E06, 0x0E07, 0x0E08, 0x0E1B, 0x1035, 0x3007, 0x3008]
ATTACHMENT_PROPS = [0x0E20, 0x3704, 0x3705, 0x3707, 0x370E, 0x3001, 0x3007, 0x3008]
RECIPIENT_PROPS = [0x0C15, 0x3001, 0x3003, 0x39FE]
PSETID_APPOINTMENT = bytes.fromhex("0220060000000000c000000000000046")
LIDS = {0x820D: "appointment_start", 0x820E: "appointment_end", 0x8208: "location"}

# value types: PtypInteger16 2, PtypInteger32 3, PtypBoolean 0xB, PtypInteger64 0x14,
# PtypString8 0x1E, PtypString 0x1F, PtypTime 0x40, PtypBinary 0x102
def value(e):
    vt = e.value_type
    if vt in (0x001E, 0x001F):
        # An entry with no data (heap reference 0) is the empty string.
        return e.data_as_string if e.data else ""
    if vt == 0x0040:
        d = e.data
        return struct.unpack("<q", d)[0] if d and len(d) == 8 else None
    if vt in (0x0002, 0x0003, 0x0014):
        return e.data_as_integer
    if vt == 0x000B:
        return e.data_as_boolean
    d = e.data
    return {"type": vt, "hex": d.hex() if d is not None else None}


def props(record_set, wanted):
    out = {}
    for e in record_set.entries:
        if e.entry_type in wanted:
            out["%04X" % e.entry_type] = value(e)
    return out


def item_props(item, wanted):
    out = {}
    for rs in item.record_sets:
        out.update(props(rs, wanted))
    return out


def named_ids(f):
    """{property ID: name} for the PSETID_Appointment numeric names WLP reads."""
    m = f.name_to_id_map
    if m is None:
        return {}
    guids = entries = None
    for rs in m.record_sets:
        for e in rs.entries:
            if e.entry_type == 0x0002:
                guids = e.data or b""
            elif e.entry_type == 0x0003:
                entries = e.data or b""
    if guids is None or entries is None:
        return {}
    out = {}
    for i in range(0, len(entries) - 7, 8):
        name, guid_kind, idx = struct.unpack_from("<IHH", entries, i)
        if guid_kind & 1:  # string name
            continue
        g = guid_kind >> 1
        if g < 3:
            continue
        g -= 3
        if guids[g * 16:g * 16 + 16] != PSETID_APPOINTMENT:
            continue
        if name in LIDS:
            out[0x8000 + idx] = LIDS[name]
    return out


def message(m, folder, named):
    o = {"node_id": "0x%08X" % m.identifier, "folder": folder}
    o["props"] = item_props(m, set(MESSAGE_PROPS))
    if "0037" in o["props"]:
        # pypff's own subject getter drops the two-character prefix marker
        # ([MS-PST] 2.5.3.1.1.1); compare against it, not the raw entry.
        # pypff offers that getter on e-mail-like items only; for the rest
        # (contacts, distribution lists) apply the same rule to the entry.
        if hasattr(m, "subject"):
            o["props"]["0037"] = m.subject or ""
        elif (o["props"]["0037"] or "").startswith("\x01"):
            o["props"]["0037"] = o["props"]["0037"][2:]
    named_vals = item_props(m, set(named))
    for pid, name in named.items():
        o[name] = named_vals.get("%04X" % pid)
    atts = []
    for j in range(getattr(m, "number_of_attachments", 0) or 0):
        atts.append(item_props(m.get_attachment(j), set(ATTACHMENT_PROPS)))
    o["attachments"] = atts
    recips = []
    r = getattr(m, "recipients", None)
    if r is not None:
        for rs in r.record_sets:
            recips.append(props(rs, set(RECIPIENT_PROPS)))
    o["recipients"] = recips
    return o


def walk(folder, path, named, out):
    for i in range(folder.number_of_sub_messages):
        out.append(message(folder.get_sub_message(i), "/".join(path), named))
    for i in range(folder.number_of_sub_folders):
        sub = folder.get_sub_folder(i)
        walk(sub, path + [sub.name or ""], named, out)


def main():
    f = pypff.file()
    f.open(sys.argv[1])
    named = named_ids(f)
    out = []
    walk(f.root_folder, [], named, out)
    for i in range(f.number_of_orphan_items):
        out.append(message(f.get_orphan_item(i), None, named))
    for o in out:
        print(json.dumps(o, ensure_ascii=False, sort_keys=True))
    print(json.dumps({"summary": True, "libpff": pypff.get_version(), "messages": len(out),
                      "orphans": f.number_of_orphan_items, "encryption_type": f.encryption_type,
                      "content_type": f.content_type}), file=sys.stderr)


if __name__ == "__main__":
    main()
