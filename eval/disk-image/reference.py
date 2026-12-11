#!/usr/bin/env python3
"""Evaluation only: the reference side of eval/disk-image.

Prints what libyal's Python bindings and The Sleuth Kit read, in the same
line format as the Rust harness (src/main.rs), so the two can be diffed.

  reference.py media <ewf|vhdi|vmdk|qcow|raw> <image>   size and SHA-256 of the media
  reference.py files <raw image> [<offset>]              TSK: every allocated file and ADS
  reference.py vss <raw image> [<offset>]                libvshadow: every store's view

Run with the interpreter that has libewf-python, libvhdi-python,
libvmdk-python, libqcow-python and libvshadow-python installed (python3 -I).
"""
import hashlib
import os
import subprocess
import sys


def sha_of_reader(read, size):
    h = hashlib.sha256()
    pos = 0
    while pos < size:
        k = min(1 << 20, size - pos)
        b = read(pos, k)
        if not b:
            break
        h.update(b)
        pos += len(b)
    return pos, h.hexdigest()


def media(kind, path):
    if kind == "raw":
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            def rd(p, k):
                f.seek(p)
                return f.read(k)
            n, h = sha_of_reader(rd, size)
        return [f"{size}\t{n}\t{h}"]
    if kind == "ewf":
        import pyewf
        h = pyewf.handle()
        h.open(pyewf.glob(path))
    elif kind == "vhdi":
        import pyvhdi
        h = pyvhdi.file()
        h.open(path)
    elif kind == "vmdk":
        import pyvmdk
        h = pyvmdk.handle()
        h.open(path)
        h.open_extent_data_files()
    elif kind == "qcow":
        import pyqcow
        h = pyqcow.file()
        h.open(path)
    else:
        raise SystemExit(f"unknown kind {kind}")
    size = h.get_media_size()

    def rd(p, k):
        return h.read_buffer_at_offset(k, p)
    n, digest = sha_of_reader(rd, size)
    return [f"{size}\t{n}\t{digest}"]


def files(path, offset):
    """Every allocated regular file and named stream, as TSK lists them."""
    sector = offset // 512
    args = ["-o", str(sector)] if offset else []
    out = subprocess.run(["fls", "-r", "-p", "-u"] + args + [path],
                         capture_output=True, check=True).stdout.decode("utf-8", "surrogateescape")
    lines = []
    for line in out.splitlines():
        meta, name = line.split("\t", 1)
        t, addr = meta.split(" ", 1)
        addr = addr.rstrip(":").strip()
        if not t.endswith("/r") or addr.startswith("*"):
            continue
        # skip $OrphanFiles and TSK's virtual entries
        if name.startswith("$OrphanFiles"):
            continue
        # TSK writes a named $DATA stream as name:stream with type 128
        parts = addr.split("-")
        if len(parts) == 3 and parts[1] != "128":
            continue  # $INDEX_ALLOCATION and other non-$DATA attributes
        data = subprocess.run(["icat"] + args + [path, addr], capture_output=True)
        if data.returncode != 0:
            lines.append(f"{offset}\t{name}\terror\t{data.stderr.decode().strip()}")
            continue
        b = data.stdout
        lines.append(f"{offset}\t{name}\t{len(b)}\t{hashlib.sha256(b).hexdigest()}")
    return sorted(lines)


def vss(path, offset):
    import pyvshadow

    class Off:
        def __init__(self, f, off):
            self.f, self.off = f, off
            self.size = os.path.getsize(path) - off
            self.pos = 0

        def read(self, n=-1):
            self.f.seek(self.off + self.pos)
            if n is None or n < 0:
                n = self.size - self.pos
            b = self.f.read(min(n, max(0, self.size - self.pos)))
            self.pos += len(b)
            return b

        def seek(self, p, whence=0):
            self.pos = p if whence == 0 else (self.pos + p if whence == 1 else self.size + p)
            return self.pos

        def tell(self):
            return self.pos

        def get_size(self):
            return self.size

    f = open(path, "rb")
    vol = pyvshadow.volume()
    vol.open_file_object(Off(f, offset))
    lines = []
    for i in range(vol.number_of_stores):
        s = vol.get_store(i)
        size = s.volume_size

        def rd(p, k, s=s):
            return s.read_buffer_at_offset(k, p)
        n, h = sha_of_reader(rd, size)
        lines.append(f"{i + 1}\t{s.identifier}\t{s.creation_time}\t{size}\t{n}\t{h}")
    return lines


def main():
    a = sys.argv[1:]
    if a[0] == "media":
        r = media(a[1], a[2])
    elif a[0] == "files":
        r = files(a[1], int(a[2]) if len(a) > 2 else 0)
    elif a[0] == "vss":
        r = vss(a[1], int(a[2]) if len(a) > 2 else 0)
    else:
        raise SystemExit(__doc__)
    for line in r:
        print(line)


if __name__ == "__main__":
    main()
