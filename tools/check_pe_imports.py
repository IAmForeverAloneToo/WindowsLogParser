#!/usr/bin/env python3
"""Fail unless each file is a PE32+ x86-64 image whose import table lists only
Windows system DLLs (no MinGW/GCC/VC++ redistributable runtime). Reads the
import directory itself (binutils objdump misreads unstripped Go binaries).
An image with no readable imports fails, so the check cannot pass vacuously.
usage: check_pe_imports.py [--no-network] <exe>...
--no-network also fails on any networking DLL in the import table (the release
check; it says nothing about DLLs a program loads at run time, which the release
smoke test covers by running wlp.exe with its outbound traffic blocked).
Test tooling only; also kept in eval/dependency-proof/tools for the dependency proof."""
import sys, struct

SYSTEM = {"kernel32.dll", "ntdll.dll", "userenv.dll", "ws2_32.dll", "bcryptprimitives.dll", "msvcrt.dll",
          "user32.dll", "advapi32.dll", "bcrypt.dll", "shell32.dll", "ole32.dll", "secur32.dll", "crypt32.dll",
          "winmm.dll",
          # COM and the property system, which pounce.exe uses for WMI (Win32_ShadowCopy); part of Windows
          "combase.dll", "oleaut32.dll", "propsys.dll"}
NETWORK = {"ws2_32.dll", "wsock32.dll", "mswsock.dll", "wininet.dll", "winhttp.dll", "urlmon.dll", "dnsapi.dll",
           "iphlpapi.dll", "netapi32.dll", "websocket.dll", "httpapi.dll", "webio.dll", "wldap32.dll"}


def imports(path):
    b = open(path, "rb").read()
    if b[:2] != b"MZ":
        raise ValueError("no MZ header")
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    if b[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no PE signature")
    machine, nsec = struct.unpack_from("<HH", b, pe + 4)
    optsize = struct.unpack_from("<H", b, pe + 20)[0]
    opt = pe + 24
    if machine != 0x8664 or struct.unpack_from("<H", b, opt)[0] != 0x20B:
        raise ValueError("not PE32+ x86-64 (machine %#x)" % machine)
    imp_rva = struct.unpack_from("<I", b, opt + 112 + 8)[0]  # data directory 1
    secs = []
    for i in range(nsec):
        s = opt + optsize + 40 * i
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", b, s + 8)
        secs.append((va, max(vsize, rsize), rptr))

    def off(rva):
        for va, size, rptr in secs:
            if va <= rva < va + size:
                return rptr + rva - va
        raise ValueError("RVA %#x outside sections" % rva)

    names, d = [], off(imp_rva)
    while True:
        desc = struct.unpack_from("<5I", b, d)
        if desc == (0, 0, 0, 0, 0):
            break
        o = off(desc[3])
        names.append(b[o:b.index(b"\0", o)].decode("ascii").lower())
        d += 20
    return names


args = sys.argv[1:]
no_network = "--no-network" in args
args = [a for a in args if a != "--no-network"]
bad = 0
for exe in args:
    try:
        dlls = sorted(set(imports(exe)))
    except Exception as e:
        print(exe, "FAIL:", e); bad += 1; continue
    other = [x for x in dlls if x not in SYSTEM and not x.startswith("api-ms-win-")]
    if no_network:
        other += [x for x in dlls if x in NETWORK]
    ok = dlls and not other
    print(exe, "PE32+ x86-64 imports:", ", ".join(dlls) or "(none)",
          ("-> system DLLs only" + (", no networking DLL" if no_network else "")) if ok else "-> FAIL %s" % (other or "no imports found"))
    bad += not ok
sys.exit(1 if bad else 0)
