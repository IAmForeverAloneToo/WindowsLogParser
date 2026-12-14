#!/usr/bin/env python3
"""Write THIRD-PARTY-LICENSES.txt for the Windows x64 release of wlp.exe.

Usage: python3 -I tools/third_party_licenses.py <cargo-metadata.json> <out.txt>

The metadata is `cargo metadata --format-version 1 --locked
--filter-platform x86_64-pc-windows-msvc`. Every crate reachable from wlp by
normal (non-dev, non-build) dependencies is listed with its version, source,
license expression and the license, copying, notice and copyright files it
ships, verbatim. A crate from a git checkout that ships none in its own
directory gets the files at the root of its repository checkout. A crate that
ships no license file at all is listed with its authors and license
expression, and the standard text of each license it names is included once
at the end, taken verbatim from another crate in the list; the run fails if
no such text is available, or if any crate's license expression names a
license outside the permissive set below.
"""
import json
import os
import re
import sys

# Crates that compile C source they bundle into wlp.exe: the C code's own notice,
# copied verbatim from the source file (the crate's license file covers only the
# Rust crate). SQLite is in the public domain (https://www.sqlite.org/copyright.html);
# its amalgamation carries the author's disclaimer in place of a license.
BUNDLED_C = {"libsqlite3-sys": "sqlite3/sqlite3.c"}
# Crates that compile bundled C whose license files sit in the bundled tree rather
# than at the crate root: copied verbatim. liblzma is 0BSD (xz/COPYING says so);
# zstd's BSD text is zstd/LICENSE (zstd is dual BSD-3-Clause or GPLv2; the crate
# declares the BSD side).
BUNDLED_C_FILES = {"liblzma-sys": ["xz/COPYING", "xz/COPYING.0BSD"], "zstd-sys": ["zstd/LICENSE"]}

# LICENSE*, COPYING*, ... and also <name>-LICENSE (yaml-rust2 ships MIT-LICENSE and Apache-LICENSE)
LICENSE_FILE = re.compile(r"^(licen[cs]e|copying|notice|copyright|unlicense)|^[A-Za-z0-9.]+-licen[cs]e(\.[a-z]+)?$", re.I)
PERMISSIVE = {"MIT", "Apache-2.0", "Unlicense", "BSD-2-Clause", "BSD-3-Clause", "Zlib", "BSL-1.0",
              "CC0-1.0", "MIT-0", "Unicode-3.0", "LLVM-exception", "0BSD"}


def license_files(d):
    out = []
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name)
        if LICENSE_FILE.match(name) and os.path.isfile(p):
            out.append(p)
    return out


def git_root(d):
    """Root of a cargo git checkout (the directory that holds .git or .cargo-ok)."""
    cur = d
    while True:
        if os.path.exists(os.path.join(cur, ".git")) or os.path.exists(os.path.join(cur, ".cargo-ok")):
            return cur
        up = os.path.dirname(cur)
        if up == cur:
            return None
        cur = up


def bundled_notice(path, problems, p):
    """The version line and the first disclaimer comment of a bundled C amalgamation, verbatim."""
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
    except OSError as e:
        problems.append(f"{p['name']} {p['version']}: cannot read bundled source {path}: {e}")
        return ""
    head = next((i for i, x in enumerate(lines[:20]) if "amalgamation of many separate C source files" in x), None)
    start = next((i for i, x in enumerate(lines) if "The author disclaims copyright" in x), None)
    if head is None or start is None:
        problems.append(f"{p['name']} {p['version']}: no notice found in bundled source {path}")
        return ""
    end = next(i for i in range(start, len(lines)) if lines[i].startswith("****"))
    ver = re.search(r"version (\d+\.\d+\.\d+)", " ".join(lines[head:head + 3]))
    rel = os.path.relpath(path, os.path.dirname(os.path.dirname(path)))
    return (f"\n----- bundled C source {rel}: SQLite {ver.group(1) if ver else '(version not found)'}, "
            "compiled into wlp.exe; its notice, verbatim -----\n\n" + "\n".join(lines[start - 2:end]).rstrip() + "\n")


def ids(expr):
    return set(re.findall(r"[A-Za-z0-9.\-]+", (expr or "").replace("/", " OR "))) - {"OR", "AND", "WITH"}


def main():
    meta = json.load(open(sys.argv[1], encoding="utf-8"))
    pk = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    root = meta["resolve"]["root"]
    seen, stack = set(), [root]
    while stack:
        i = stack.pop()
        if i in seen:
            continue
        seen.add(i)
        for d in nodes[i]["deps"]:
            if any(k["kind"] is None for k in d["dep_kinds"]):
                stack.append(d["pkg"])
    seen.discard(root)
    # the workspace's own crates (forensicat-core) are part of wlp, not third-party
    seen -= set(meta.get("workspace_members", []))
    crates = sorted((pk[i] for i in seen), key=lambda p: (p["name"], p["version"]))

    problems, sections, missing = [], [], []
    texts = {}  # license id -> (crate, path) of a verbatim standard text
    for p in crates:
        expr = p["license"] or ""
        bad = ids(expr) - PERMISSIVE
        if not expr or bad:
            problems.append(f"{p['name']} {p['version']}: license {expr!r} not in the permissive set ({sorted(bad)})")
        d = os.path.dirname(p["manifest_path"])
        files = license_files(d)
        if p.get("license_file"):
            lf = os.path.join(d, p["license_file"])
            if lf not in files:
                files.append(lf)
        where = "crate"
        if not files and (p["source"] or "").startswith("git+"):
            r = git_root(d)
            if r and r != d:
                files = license_files(r)
                where = "repository root of the git checkout"
        for f in files:
            n = os.path.basename(f).upper()
            if "APACHE" in n and "LLVM" not in n and "A2LLVM" not in n:
                texts.setdefault("Apache-2.0", (p, f))
            elif re.search(r"MIT(?!0)", n) and "MIT0" not in n:
                texts.setdefault("MIT", (p, f))
        src = p["source"] or "local"
        head = f"{p['name']} {p['version']}\n  source: {src}\n  license: {expr}\n"
        if p.get("authors"):
            head += "  authors: " + "; ".join(p["authors"]) + "\n"
        if p.get("repository"):
            head += f"  repository: {p['repository']}\n"
        if files:
            body = "".join(
                f"\n----- {os.path.basename(f)} ({where}) -----\n\n"
                + open(f, encoding="utf-8", errors="replace").read().rstrip() + "\n"
                for f in files)
        else:
            missing.append(p)
            body = ("\n  This crate ships no license file. It is licensed under the license(s) named above;\n"
                    "  their standard texts are reproduced in STANDARD LICENSE TEXTS at the end of this file.\n")
        for rel in BUNDLED_C_FILES.get(p["name"], []):
            f = os.path.join(d, rel)
            try:
                text = open(f, encoding="utf-8", errors="replace").read().rstrip()
            except OSError as e:
                problems.append(f"{p['name']} {p['version']}: cannot read bundled license {rel}: {e}")
                continue
            body += f"\n----- bundled C source license {rel}, compiled into wlp.exe; verbatim -----\n\n{text}\n"
        if p["name"] in BUNDLED_C:
            body += bundled_notice(os.path.join(d, BUNDLED_C[p["name"]]), problems, p)
        sections.append(head + body)

    std = []
    for p in missing:
        # an OR expression needs one of its licenses; take every one we have, require at least one
        have = [x for x in sorted(ids(p["license"])) if x in texts]
        if not have:
            problems.append(f"{p['name']} {p['version']}: no license file and no standard text for {p['license']!r}")
    for lid in sorted({x for p in missing for x in ids(p["license"]) if x in texts}):
        src_p, f = texts[lid]
        std.append(f"===== {lid} (verbatim from {src_p['name']} {src_p['version']}, {os.path.basename(f)}) =====\n\n"
                   + open(f, encoding="utf-8", errors="replace").read().rstrip() + "\n")

    if problems:
        for x in problems:
            print("third_party_licenses: " + x, file=sys.stderr)
        sys.exit(1)

    rule = "\n" + "=" * 78 + "\n\n"
    out = ("THIRD-PARTY SOFTWARE IN wlp.exe (Windows x64)\n\n"
           f"wlp.exe statically links the {len(crates)} Rust crates below (every crate reachable from wlp\n"
           "by normal dependencies for x86_64-pc-windows-msvc, from Cargo.lock), and the Rust standard\n"
           "library (MIT OR Apache-2.0, https://github.com/rust-lang/rust). Each entry gives the crate's\n"
           "license expression and the license, notice and copyright files it ships, verbatim.\n"
           "Generated by tools/third_party_licenses.py.\n"
           + rule + rule.join(sections)
           + (rule + "STANDARD LICENSE TEXTS\n\n" + "\n".join(std) if std else ""))
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as fh:
        fh.write(out)
    print(f"third_party_licenses: {len(crates)} crates, {len(missing)} without a license file "
          f"({', '.join(p['name'] + ' ' + p['version'] for p in missing) or 'none'}), {len(out)} bytes")


if __name__ == "__main__":
    main()
