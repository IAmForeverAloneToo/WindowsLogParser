#!/usr/bin/env python3
"""Build and check the portable Windows x64 release zip of wlp.

  package_release.py build --exe wlp.exe --licenses THIRD-PARTY-LICENSES.txt \\
      --build-info BUILD-INFO.txt --out-dir dist
  package_release.py check <zip> [--extract <dir>]
  package_release.py check-dir <extracted-folder>

build writes dist/wlp-<version>-windows-x64.zip and a .sha256 file beside it
(`<hash>  <zip name>`, the format of sha256sum and of Get-FileHash's hash). The
zip holds one folder, wlp-<version>-windows-x64/, with wlp.exe, README.md,
docs/*.md, THIRD-PARTY-LICENSES.txt, BUILD-INFO.txt and SHA256SUMS.txt (the
SHA-256 of every other file in the folder). Entries are sorted and carry the
commit's time, so the same inputs give the same zip bytes.

check verifies a zip against its .sha256 file, that it holds exactly that
layout (one executable, no DLLs or installers), that SHA256SUMS.txt matches
every file (the release smoke test runs wlp.exe --version); with
--extract it also unpacks the zip. check-dir re-checks an already extracted
folder (for example one unpacked by Windows' own Expand-Archive) against its
SHA256SUMS.txt. Python standard library only.
"""
import argparse
import hashlib
import os
import re
import sys
import zipfile

DOCS = ["README.md"]  # plus every docs/*.md
SUMS = "SHA256SUMS.txt"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def version(repo):
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', open(os.path.join(repo, "Cargo.toml"), encoding="utf-8").read())
    return m.group(1)


def build(a):
    repo = os.path.abspath(a.repo)
    ver = version(repo)
    folder = f"wlp-{ver}-windows-x64"
    files = {}
    files["wlp.exe"] = open(a.exe, "rb").read()
    if files["wlp.exe"][:2] != b"MZ":
        sys.exit("package_release: --exe is not a Windows executable")
    for d in DOCS:
        files[d] = open(os.path.join(repo, d), "rb").read()
    for name in sorted(os.listdir(os.path.join(repo, "docs"))):
        if name.endswith(".md"):
            files["docs/" + name] = open(os.path.join(repo, "docs", name), "rb").read()
    files["THIRD-PARTY-LICENSES.txt"] = open(a.licenses, "rb").read()
    files["BUILD-INFO.txt"] = open(a.build_info, "rb").read()
    files[SUMS] = "".join(f"{sha256(files[n])}  {n}\n" for n in sorted(files)).encode()
    # zip times are local-time fields with 2 s resolution; use the commit's UTC time
    t = tuple(int(x) for x in re.split(r"[-T:Z]", a.timestamp)[:6])
    os.makedirs(a.out_dir, exist_ok=True)
    zpath = os.path.join(a.out_dir, folder + ".zip")
    with zipfile.ZipFile(zpath, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n in sorted(files):
            zi = zipfile.ZipInfo(f"{folder}/{n}", date_time=t)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zi.create_system = 0  # MS-DOS: no Unix permissions for Windows tools to misread
            z.writestr(zi, files[n])
    zbytes = open(zpath, "rb").read()
    with open(zpath + ".sha256", "w", encoding="ascii", newline="\n") as f:
        f.write(f"{sha256(zbytes)}  {folder}.zip\n")
    print(f"package_release: {zpath} {len(zbytes)} bytes sha256 {sha256(zbytes)}")
    print(f"package_release: wlp.exe {len(files['wlp.exe'])} bytes sha256 {sha256(files['wlp.exe'])}")
    for n in sorted(files):
        print(f"  {folder}/{n}  {len(files[n])}")
    check_zip(zpath, None)


def check_sums(folder, read):
    """read(name) -> bytes or None. Returns the checked names."""
    raw = read(SUMS)
    if raw is None:
        raise SystemExit(f"package_release: {SUMS} missing")
    names = []
    for line in raw.decode("ascii").splitlines():
        h, n = line.split("  ", 1)
        b = read(n)
        if b is None:
            raise SystemExit(f"package_release: {n} listed in {SUMS} is missing")
        if sha256(b) != h:
            raise SystemExit(f"package_release: {n}: SHA-256 {sha256(b)} != {h} in {SUMS}")
        names.append(n)
    return names


def check_layout(folder, names):
    m = re.fullmatch(r"wlp-(\d+\.\d+\.\d+)-windows-x64", folder)
    if not m:
        raise SystemExit(f"package_release: unexpected top folder {folder!r}")
    want = {"wlp.exe", "README.md", "THIRD-PARTY-LICENSES.txt", "BUILD-INFO.txt"}
    got = set(names)
    if not want <= got:
        raise SystemExit(f"package_release: missing {sorted(want - got)}")
    extra = [n for n in got - want if not re.fullmatch(r"docs/[A-Za-z0-9_.\-]+\.md", n)]
    if extra:
        raise SystemExit(f"package_release: unexpected files {sorted(extra)}")
    if not any(n.startswith("docs/") for n in got):
        raise SystemExit("package_release: no docs")
    return m.group(1)


def check_zip(zpath, extract):
    zbytes = open(zpath, "rb").read()
    side = zpath + ".sha256"
    want = open(side, encoding="ascii").read().split()
    if want[1:] != [os.path.basename(zpath)] or want[0] != sha256(zbytes):
        raise SystemExit(f"package_release: {zpath} SHA-256 {sha256(zbytes)} does not match {side}: {want}")
    with zipfile.ZipFile(zpath) as z:
        entries = [i.filename for i in z.infolist()]
        tops = {e.split("/", 1)[0] for e in entries}
        if len(tops) != 1:
            raise SystemExit(f"package_release: zip must hold one folder, has {sorted(tops)}")
        folder = tops.pop()
        inner = {e[len(folder) + 1:]: e for e in entries if not e.endswith("/")}
        names = check_sums(folder, lambda n: z.read(inner[n]) if n in inner else None)
        if sorted(set(inner) - {SUMS}) != sorted(names):
            raise SystemExit(f"package_release: files not covered by {SUMS}: {sorted(set(inner) - {SUMS} - set(names))}")
        ver = check_layout(folder, names)
        if extract:
            z.extractall(extract)
    print(f"package_release: ok {zpath}: sha256 {want[0]} matches; {folder}/ holds {len(names)} files "
          f"+ {SUMS}, all hashes match; one executable (wlp.exe); version {ver}")
    return folder


def check_dir(path):
    path = os.path.abspath(path)
    folder = os.path.basename(path)

    def read(n):
        p = os.path.join(path, *n.split("/"))
        return open(p, "rb").read() if os.path.isfile(p) else None
    names = check_sums(folder, read)
    on_disk = []
    for root, _, fs in os.walk(path):
        for f in fs:
            on_disk.append(os.path.relpath(os.path.join(root, f), path).replace(os.sep, "/"))
    if sorted(set(on_disk) - {SUMS}) != sorted(names):
        raise SystemExit(f"package_release: unexpected files in {path}: {sorted(set(on_disk) - {SUMS} - set(names))}")
    ver = check_layout(folder, names)
    print(f"package_release: ok {path}: {len(names)} files match {SUMS}; version {ver}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--repo", default=".")
    b.add_argument("--exe", required=True)
    b.add_argument("--licenses", required=True)
    b.add_argument("--build-info", required=True)
    b.add_argument("--timestamp", required=True, help="UTC time for zip entries, YYYY-MM-DDTHH:MM:SSZ")
    b.add_argument("--out-dir", required=True)
    c = sub.add_parser("check")
    c.add_argument("zip")
    c.add_argument("--extract")
    d = sub.add_parser("check-dir")
    d.add_argument("folder")
    a = ap.parse_args()
    if a.cmd == "build":
        build(a)
    elif a.cmd == "check":
        check_zip(a.zip, a.extract)
    else:
        check_dir(a.folder)


if __name__ == "__main__":
    main()
