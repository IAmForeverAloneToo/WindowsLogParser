#!/usr/bin/env python3
"""Create damaged variants of a raw $MFT. usage: damage_mft.py <MFT> <outdir>
Writes <outdir>/<name>.MFT and <outdir>/damage.json {name: [touched record ids] or null(all)}."""
import sys, os, json, random, struct
src = open(sys.argv[1], "rb").read(); out = sys.argv[2]; os.makedirs(out, exist_ok=True)
R = 1024; man = {}
def save(name, data, touched):
    open(os.path.join(out, name + ".MFT"), "wb").write(data); man[name] = touched
def rec_attr_off(b, n): return struct.unpack_from("<H", b, n * R + 0x14)[0]
save("trunc_midrecord", src[:100 * R + 517], [100])
b = bytearray(src); b[71 * R + 510] ^= 0xFF; save("torn_fixup_71", bytes(b), [71])
b = bytearray(src); struct.pack_into("<I", b, 72 * R + rec_attr_off(b, 72) + 4, 0); save("attrlen_zero_72", bytes(b), [72])
b = bytearray(src); struct.pack_into("<I", b, 73 * R + rec_attr_off(b, 73) + 4, 0xFFFFFFF0); save("attrlen_huge_73", bytes(b), [73])
b = bytearray(src); struct.pack_into("<H", b, 74 * R + 0x14, 0xFFF8); save("attroff_huge_74", bytes(b), [74])
b = bytearray(src); struct.pack_into("<H", b, 75 * R + 6, 0xFFFF); save("usa_count_huge_75", bytes(b), [75])
# FILE_NAME name length past the attribute end in record 76
b = bytearray(src); off = 76 * R + rec_attr_off(b, 76)
while True:
    t, l = struct.unpack_from("<II", b, off)
    if t == 0x30:
        co = struct.unpack_from("<H", b, off + 0x14)[0]; b[off + co + 64] = 255; break
    if t == 0xFFFFFFFF or l == 0: break
    off += l
save("fn_namelen_huge_76", bytes(b), [76])
# attribute-list content length huge in record 80 (the 121-link file in the synthetic MFT)
b = bytearray(src); off = 80 * R + rec_attr_off(b, 80)
while True:
    t, l = struct.unpack_from("<II", b, off)
    if t == 0x20:
        if b[off + 8] == 0: struct.pack_into("<I", b, off + 0x10, 0x7FFFFFF0)
        else: struct.pack_into("<Q", b, off + 0x30, 1 << 40)
        break
    if t == 0xFFFFFFFF or l == 0: break
    off += l
save("attrlist_len_huge_80", bytes(b), [80])
rnd = random.Random(1); b = bytearray(src); touched = set()
for _ in range(500):
    i = rnd.randrange(len(b)); b[i] = rnd.randrange(256); touched.add(i // R)
save("fuzz500_seed1", bytes(b), sorted(touched))
save("zeros_1MiB", b"\0" * (1 << 20), None)
save("random_1MiB", random.Random(2).randbytes(1 << 20), None)
save("empty", b"", None)
save("tiny_100B", src[:100], None)
json.dump(man, open(os.path.join(out, "damage.json"), "w"))
print(len(man), "variants")
