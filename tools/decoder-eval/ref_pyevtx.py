"""Independent reference dump with python-evtx (test tooling only).

usage: python -I ref_pyevtx.py <file.evtx>   -> canonical JSONL on stdout
Errors are emitted as {"error": ...} lines so nothing is silently dropped.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canon  # noqa: E402
import Evtx.Evtx as E  # noqa: E402
import Evtx.Nodes as N  # noqa: E402


def raw_values(record):
    """Raw typed values python-evtx's renderer is known to mangle, read straight
    from the substitution bytes it parsed (all nested BinXML included):
      - string arrays (0x81): python-evtx's regex-based rendering drops empty
        elements and mis-splits some strings; decode UTF-16LE and split on NUL
      - booleans (0x0d): python-evtx renders any non-zero int32 as "True"
    """
    arrays, bools = [], []

    def walk(root, depth):
        if depth > 8:
            return
        for sub in root.substitutions():
            if isinstance(sub, N.WstringArrayTypeNode):
                b = bytes(sub.binary())
                items = b.decode("utf-16le", errors="replace").split("\x00")
                if items and items[-1] == "":
                    items = items[:-1]
                arrays.append(items)
            elif isinstance(sub, N.BooleanTypeNode):
                bools.append(sub.int32())
            elif isinstance(sub, N.BXmlTypeNode):
                walk(sub.root(), depth + 1)

    try:
        walk(record.root(), 0)
    except Exception:  # noqa: BLE001
        pass
    return arrays, bools


def filetime_subs(record):
    """Raw FILETIME qwords of the record's top-level substitutions.

    python-evtx renders FILETIMEs through a float (about 1us precision), so the
    raw values are what lets the comparison check 100ns precision exactly."""
    out = []
    try:
        for sub in record.root().substitutions():
            if isinstance(sub, N.FiletimeTypeNode):
                out.append(sub.unpack_qword(0))
    except Exception:  # noqa: BLE001
        pass
    return out


def main(path, include_inactive=False):
    w = sys.stdout
    with E.Evtx(path) as f:
        fh = f.get_file_header()
        for ci, chunk in enumerate(fh.chunks(include_inactive=include_inactive)):
            try:
                if not chunk.check_magic():
                    w.write(json.dumps({"error": "bad chunk magic", "chunk": ci}) + "\n")
                    continue
                recs = chunk.records()
                while True:
                    try:
                        r = next(recs)
                    except StopIteration:
                        break
                    except Exception as e:  # noqa: BLE001
                        w.write(json.dumps({"error": "record iteration: %r" % e, "chunk": ci}) + "\n")
                        break
                    try:
                        lv = canon.leaves(r.xml())
                        arrays, bools = raw_values(r)
                        w.write(json.dumps({
                            "chunk": ci,
                            "record_id": r.record_num(),
                            "header_filetime": r.unpack_qword(0x10),
                            "filetime_subs": filetime_subs(r),
                            "raw_string_arrays": arrays,
                            "raw_bools": bools,
                            "key": canon.key_fields(lv),
                            "leaves": lv,
                        }, ensure_ascii=False) + "\n")
                    except Exception as e:  # noqa: BLE001
                        w.write(json.dumps({"error": "render: %r" % e, "chunk": ci,
                                            "record_id": r.record_num()}) + "\n")
            except Exception as e:  # noqa: BLE001
                w.write(json.dumps({"error": "chunk: %r" % e, "chunk": ci}) + "\n")


if __name__ == "__main__":
    # --include-inactive also reads chunks past the header's chunk count
    # (dirty logs), which python-evtx skips by default.
    main(sys.argv[1], "--include-inactive" in sys.argv[2:])
