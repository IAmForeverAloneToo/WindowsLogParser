#!/usr/bin/env python3
"""Damaged registry variants. usage: damage_reg.py <scratch> <outdir>"""
import sys, os, struct, random, json, shutil
S, out = sys.argv[1], sys.argv[2]; os.makedirs(out, exist_ok=True)
P = os.path.join(S, "pubreg"); man = {}
nt = open(os.path.join(P, "regipy_NTUSER.DAT"), "rb").read()
def cell(b, off): return 0x1000 + off + 4  # start of cell data
root = struct.unpack_from("<I", b := nt, 0x24)[0]
rk = cell(nt, root)
assert nt[rk:rk+2] == b"nk"
rcount, rlist = struct.unpack_from("<I", nt, rk + 0x14)[0], struct.unpack_from("<I", nt, rk + 0x1C)[0]
lst = cell(nt, rlist); sig = nt[lst:lst+2]
child = struct.unpack_from("<I", nt, lst + 4)[0]; ck = cell(nt, child)
cyc = bytearray(nt)
struct.pack_into("<I", cyc, ck + 0x14, rcount); struct.pack_into("<I", cyc, ck + 0x1C, rlist)
def save(name, files):
    d = os.path.join(out, name); os.makedirs(d, exist_ok=True); paths = []
    for fn, data in files:
        p = os.path.join(d, fn); open(p, "wb").write(data); paths.append(p)
    man[name] = paths
save("cycle_child_points_to_root_list", [("NTUSER.DAT", bytes(cyc))])
for i in range(40):
    r = random.Random(100 + i); b = bytearray(nt)
    for _ in range(20):
        j = r.randrange(0x1000, len(b)); b[j] = r.randrange(256)
    save("fuzz_hive_%02d" % i, [("NTUSER.DAT", bytes(b))])
tx = [open(os.path.join(P, f), "rb").read() for f in ("regipy_transactions_NTUSER.DAT", "regipy_transactions_ntuser.dat.log1", "regipy_transactions_ntuser.dat.log2")]
for i in range(20):
    r = random.Random(500 + i); l1 = bytearray(tx[1])
    for _ in range(10):
        j = r.randrange(0x200, len(l1)); l1[j] = r.randrange(256)
    save("fuzz_log1_%02d" % i, [("NTUSER.DAT", tx[0]), ("NTUSER.DAT.LOG1", bytes(l1)), ("NTUSER.DAT.LOG2", tx[2])])
save("log1_truncated_half", [("NTUSER.DAT", tx[0]), ("NTUSER.DAT.LOG1", tx[1][:len(tx[1]) // 2 + 7]), ("NTUSER.DAT.LOG2", tx[2])])
save("hive_truncated_half_with_logs", [("NTUSER.DAT", tx[0][:len(tx[0]) // 2 + 3]), ("NTUSER.DAT.LOG1", tx[1]), ("NTUSER.DAT.LOG2", tx[2])])
save("zeros_hive", [("NTUSER.DAT", b"\0" * 65536)])
save("random_hive", [("NTUSER.DAT", random.Random(7).randbytes(65536))])
save("empty_hive", [("NTUSER.DAT", b"")])
save("random_logs", [("NTUSER.DAT", tx[0]), ("NTUSER.DAT.LOG1", random.Random(8).randbytes(65536)), ("NTUSER.DAT.LOG2", random.Random(9).randbytes(65536))])
json.dump(man, open(os.path.join(out, "damage.json"), "w"))
print(len(man), "variants; root list sig", sig)
