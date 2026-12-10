"""Write a ZIP of a directory tree with Python's zipfile (test tooling only).

usage: python -I tools/zip_tree.py <directory> <archive.zip> [--zip64]

Members are the tree's regular files, named by their path relative to the
directory with `/` separators, Deflate-compressed, in sorted order. --zip64
uses zipfile's force_zip64 for every member: version needed 4.5 and ZIP64 size
fields in each local header (the central directory carries them only when a
size needs them, which none here does), so part of the reader's ZIP64
handling is exercised without a 4 GiB file. Used by CI to compare a run on the archive with a run on
the directory.
"""
import os
import sys
import zipfile


def main():
    args = [a for a in sys.argv[1:] if a != "--zip64"]
    zip64 = "--zip64" in sys.argv[1:]
    root, dest = args[0], args[1]
    names = []
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in files:
            p = os.path.join(d, f)
            if os.path.isfile(p) and not os.path.islink(p):
                names.append(os.path.relpath(p, root).replace(os.sep, "/"))
    names.sort()
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for n in names:
            with open(os.path.join(root, *n.split("/")), "rb") as src, z.open(
                n, "w", force_zip64=zip64
            ) as dst:
                for block in iter(lambda: src.read(1 << 20), b""):
                    dst.write(block)
    print("%s: %d members%s" % (dest, len(names), " (ZIP64 fields)" if zip64 else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
