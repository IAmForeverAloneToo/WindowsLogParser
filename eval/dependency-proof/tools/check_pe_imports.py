#!/usr/bin/env python3
"""Fail unless every DLL a PE imports is a Windows system DLL (no MinGW/GCC/
VC++ redistributable runtime). Uses x86_64-w64-mingw32-objdump.
usage: check_pe_imports.py <exe>..."""
import sys, subprocess, re
SYSTEM = {"kernel32.dll", "ntdll.dll", "userenv.dll", "ws2_32.dll", "bcryptprimitives.dll", "msvcrt.dll",
          "user32.dll", "advapi32.dll", "bcrypt.dll", "shell32.dll", "ole32.dll", "secur32.dll", "crypt32.dll"}
bad = 0
for exe in sys.argv[1:]:
    out = subprocess.run(["x86_64-w64-mingw32-objdump", "-p", exe], capture_output=True, text=True, check=True).stdout
    if "PE32+" not in out and "pei-x86-64" not in out:
        print(exe, "is not a PE32+ x86-64 image"); bad += 1
    dlls = sorted({m.lower() for m in re.findall(r"DLL Name: (\S+)", out)})
    other = [d for d in dlls if d not in SYSTEM and not d.startswith("api-ms-win-")]
    print(exe, "imports:", ", ".join(dlls), "-> NON-SYSTEM: %s" % other if other else "-> system DLLs only")
    bad += bool(other)
sys.exit(1 if bad else 0)
