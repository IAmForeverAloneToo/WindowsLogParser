#!/usr/bin/env python3
"""Independent reference for WLP's USN journal decoding (test-only, never shipped).

Reads an extracted $UsnJrnl:$J with dissect.ntfs (Fox-IT, pinned in
tools/requirements-usn-reference.txt) and prints one JSON line per record, in
the same schema as eval/usn-decoder and tools/verify_usn.py use:

  {"offset", "version", "usn", "filetime", "file": [entry, seq, high],
   "parent": [entry, seq, high], "reasons", "source_info", "security_id",
   "attributes", "name"[, "full_path"]}

With --mft, also resolves each record's path against that $MFT the way
dissect.ntfs does (parent directory from the MFT + the record's own name).
dissect.ntfs yields version 2 records only; that is a limit of the reference,
and is why V3/V4 are checked against hand-built journals instead.
"""
import argparse
import json
import sys

from dissect.ntfs import NTFS
from dissect.ntfs.usnjrnl import UsnJrnl


def ref(r):
    return [r.SegmentNumberLowPart | (r.SegmentNumberHighPart << 32), r.SequenceNumber, 0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("usn")
    ap.add_argument("--mft")
    a = ap.parse_args()
    ntfs = None
    if a.mft:
        ntfs = NTFS(mft=open(a.mft, "rb"))
    with open(a.usn, "rb") as fh:
        for rec in UsnJrnl(fh, ntfs).records():
            r = rec.record
            out = {
                "offset": rec.offset,
                "version": f"{rec.header.MajorVersion}.{rec.header.MinorVersion}",
                "usn": r.Usn,
                "filetime": r.TimeStamp,
                "file": ref(r.FileReferenceNumber),
                "parent": ref(r.ParentFileReferenceNumber),
                "reasons": r.Reason,
                "source_info": r.SourceInfo,
                "security_id": r.SecurityId,
                "attributes": r.FileAttributes,
                "name": rec.filename,
            }
            if ntfs is not None:
                try:
                    out["full_path"] = rec.full_path
                except Exception as e:  # recorded, not hidden
                    out["full_path_error"] = f"{type(e).__name__}: {e}"
            sys.stdout.write(json.dumps(out, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
