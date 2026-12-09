"""Canonical record model shared by the decoder-evaluation scripts.

Test tooling only. Never imported by WLP at runtime.

A record is reduced to:
  - header fields (record id, raw header FILETIME) when the decoder exposes them
  - every element of the rendered event XML in document order, as
    [path, sorted attributes, text], so repeated and unnamed <Data> values,
    empty values and UserData trees are all compared positionally.
"""
import datetime
import re
import xml.etree.ElementTree as ET

_NS = re.compile(r"^\{[^}]*\}")


def _tag(el):
    return _NS.sub("", el.tag)


def leaves(xml_text):
    root = ET.fromstring(xml_text)
    out = []

    def walk(el, prefix):
        path = prefix + "/" + _tag(el) if prefix else _tag(el)
        attrs = {(_NS.sub("", k)): v for k, v in sorted(el.attrib.items())}
        text = el.text or ""
        if len(el):
            # container: whitespace between children is formatting, not data
            if text.strip() == "":
                text = ""
        out.append([path, attrs, text])
        for child in el:
            walk(child, path)

    walk(root, "")
    return out


def key_fields(lv):
    """Pull the analyst-facing System fields out of the leaf list."""
    kf = {}
    for path, attrs, text in lv:
        if path == "Event/System/Provider":
            kf["provider"] = attrs.get("Name")
        elif path == "Event/System/EventID":
            kf["event_id"] = text
        elif path == "Event/System/Channel":
            kf["channel"] = text
        elif path == "Event/System/Computer":
            kf["computer"] = text
        elif path == "Event/System/EventRecordID":
            kf["event_record_id"] = text
        elif path == "Event/System/TimeCreated":
            kf["system_time"] = attrs.get("SystemTime")
    return kf


_EPOCH_1601 = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)


def time_to_ticks(s):
    """Parse a rendered SystemTime into 100ns ticks since 1601 (or None).

    Accepts python-evtx's "2016-07-08 18:12:51.681641+00:00" and ISO 8601
    "2016-07-08T18:12:51.6816408Z" with up to 9 fractional digits.
    Returns (ticks, fractional_digits)."""
    if not s:
        return None
    m = re.match(r"^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|\+00:00)?$", s)
    if not m:
        return None
    y, mo, d, h, mi, se, frac, _ = m.groups()
    try:
        base = datetime.datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), tzinfo=datetime.timezone.utc)
    except ValueError:
        return None
    delta = base - _EPOCH_1601
    ticks = (delta.days * 86400 + delta.seconds) * 10_000_000
    digits = len(frac or "")
    if frac:
        f = (frac + "000000000")[:9]
        ticks += int(f) // 100
    return ticks, digits
