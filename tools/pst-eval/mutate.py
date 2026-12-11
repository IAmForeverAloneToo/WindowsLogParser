"""Write damaged and edge-case copies of PST/OST samples (test tooling only).

usage: python -I tools/pst-eval/mutate.py <sample dir> <out dir> <N>

Two sets, both under <out>:

  edge/   one file per case below, built from the first Unicode PST and the
          first ANSI PST in <sample dir> (sorted by name). Header edits
          recompute the header CRCs ([MS-PST] 2.2.2.6 dwCRCPartial and
          dwCRCFull; the CRC is section 5.3's, which is CRC-32 with a zero
          start and no final inversion), so each file is refused or read for
          the reason its name gives and not for a bad CRC:
            wip-encrypted.pst      bCryptMethod 0x10 (NDB_CRYPT_EDPCRYPTED)
            wver37.pst             wVer 37, the WIP-capable version
            unknown-crypt.pst      bCryptMethod 0x07, which [MS-PST] does not define
            pab.pst                wMagicClient "AB" (a Personal Address Book)
            bad-crc.pst            one header byte changed, CRCs left as they were
            ansi-bad-crc.pst       the same in an ANSI file
            truncated-header.pst   the first 300 bytes only
            truncated-half.pst     the first half
            not-a-store.pst        no !BDN signature, named like a store
            empty.ost              zero bytes, named like a store
  m<i>/   N damaged copies of every sample: copies cycle through a truncation
          at a random length past the header, sixteen random bytes replaced
          past the header, and a run of 64 0xFF bytes past the header. Damage
          kept out of the header reaches the B-trees, heaps and blocks, which
          is where a reader can loop, over-allocate or panic.

  c<i>/   N copies of every Unicode PST (wVer 23) whose B-tree pages and data
          blocks were damaged and then given valid CRCs again ([MS-PST]
          2.2.2.7.1 PAGETRAILER and 2.2.2.8.1 BLOCKTRAILER: the page CRC
          covers its first 496 bytes, the block CRC its cb data bytes). The
          decoder checks those CRCs, so random damage alone is caught at the
          first read; these copies get past that check and test what the
          reader does with nonsense structures: bad entry counts, B-tree
          loops, heap and table offsets out of range, huge sizes. Pages and
          blocks are found by walking both B-trees from the header's ROOT;
          every CRC is checked against the original before anything changes,
          so a layout misread stops the script.

The random generator is seeded, so the tree is the same on every run and every
platform. tests/pst_samples.rs and CI run WLP over it and check each edge case
ends with the expected error, nothing hangs or crashes, and every event still
passes tools/verify_output.py.
"""
import os
import random
import struct
import sys
import zlib

HEADER = 564


def crc(data):
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


def fix_crcs(b):
    ver = struct.unpack_from("<H", b, 10)[0]
    struct.pack_into("<I", b, 4, crc(bytes(b[8:8 + 471])))
    if ver >= 23:
        struct.pack_into("<I", b, 524, crc(bytes(b[8:8 + 516])))
    return b


def crypt_at(b):
    return 0x201 if struct.unpack_from("<H", b, 10)[0] >= 23 else 0x1CD


def main():
    src, dst, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
    names = sorted(f for f in os.listdir(src) if os.path.isfile(os.path.join(src, f)))
    data = {f: open(os.path.join(src, f), "rb").read() for f in names}
    stores = {f: d for f, d in data.items() if d[:4] == b"!BDN"}
    uni = next(d for f, d in stores.items() if d[8:10] == b"SM" and struct.unpack_from("<H", d, 10)[0] >= 23)
    ansi = next(d for f, d in stores.items() if struct.unpack_from("<H", d, 10)[0] in (14, 15))

    edge = os.path.join(dst, "edge")
    os.makedirs(edge, exist_ok=True)

    def put(name, b):
        open(os.path.join(edge, name), "wb").write(bytes(b))

    b = bytearray(uni)
    b[crypt_at(b)] = 0x10
    put("wip-encrypted.pst", fix_crcs(b))
    b = bytearray(uni)
    struct.pack_into("<H", b, 10, 37)
    put("wver37.pst", fix_crcs(b))
    b = bytearray(uni)
    b[crypt_at(b)] = 0x07
    put("unknown-crypt.pst", fix_crcs(b))
    b = bytearray(uni)
    b[8:10] = b"AB"
    put("pab.pst", fix_crcs(b))
    b = bytearray(uni)
    b[0x40] ^= 0x01
    put("bad-crc.pst", b)
    b = bytearray(ansi)
    b[0x40] ^= 0x01
    put("ansi-bad-crc.pst", b)
    put("truncated-header.pst", uni[:300])
    put("truncated-half.pst", uni[: len(uni) // 2])
    put("not-a-store.pst", b"This is not an Outlook data file.\r\n" * 40)
    put("empty.ost", b"")
    count = 10

    rng = random.Random(20261211)
    for f, d in data.items():
        if len(d) <= HEADER + 64:
            continue
        for i in range(n):
            b = bytearray(d)
            k = i % 3
            if k == 0:
                b = b[: rng.randrange(HEADER, len(b))]
            elif k == 1:
                for _ in range(16):
                    b[rng.randrange(HEADER, len(b))] = rng.randrange(256)
            else:
                at = rng.randrange(HEADER, len(b) - 64)
                b[at:at + 64] = b"\xff" * 64
            out = os.path.join(dst, f"m{i:02d}")
            os.makedirs(out, exist_ok=True)
            open(os.path.join(out, f), "wb").write(bytes(b))
            count += 1
    for f, d in data.items():
        if d[:4] != b"!BDN" or struct.unpack_from("<H", d, 10)[0] != 23:
            continue
        pages, blocks = layout(d)
        print("%s: %d B-tree pages, %d blocks" % (f, len(pages), len(blocks)), file=sys.stderr)
        for i in range(n):
            b = bytearray(d)
            for _ in range(3):
                at = rng.choice(pages)
                for _ in range(rng.randrange(1, 6)):
                    j = at + rng.randrange(0, 492)
                    b[j] = rng.choice((0x00, 0xFF, rng.randrange(256)))
                struct.pack_into("<I", b, at + 500, crc(bytes(b[at:at + 496])))
            for _ in range(6):
                ib, cb = rng.choice(blocks)
                for _ in range(rng.randrange(1, 6)):
                    b[ib + rng.randrange(cb)] = rng.choice((0x00, 0xFF, rng.randrange(256)))
                struct.pack_into("<I", b, trailer(ib, cb) + 4, crc(bytes(b[ib:ib + cb])))
            out = os.path.join(dst, f"c{i:02d}")
            os.makedirs(out, exist_ok=True)
            open(os.path.join(out, f), "wb").write(bytes(b))
            count += 1
    print(count)


def trailer(ib, cb):
    """Offset of a Unicode block's 16-byte trailer: the block with its
    trailer is padded to a multiple of 64 bytes."""
    return ib + ((cb + 16 + 63) // 64) * 64 - 16


def layout(d):
    """The B-tree pages (512 bytes) and data blocks the store uses, found by
    walking both B-trees down from the header's ROOT ([MS-PST] 2.2.2.5:
    BREFNBT at 0xD8 and BREFBBT at 0xE8 in the Unicode header, each a bid
    then a file offset; intermediate entries are BTENTRY, 24 bytes ending in
    a BREF; BBT leaf entries are BBTENTRY, 24 bytes: bid, ib, cb, cRef).
    Every page CRC and block trailer is checked against the file."""
    pages, blocks = [], []
    stack = [struct.unpack_from("<Q", d, 0xE0)[0], struct.unpack_from("<Q", d, 0xF0)[0]]
    seen = set()
    while stack:
        at = stack.pop()
        if at in seen or at + 512 > len(d):
            sys.exit("B-tree page at %d: loop or out of the file" % at)
        seen.add(at)
        t = d[at + 496:at + 512]
        if t[0] not in (0x80, 0x81) or t[1] != t[0] or struct.unpack_from("<I", t, 4)[0] != crc(d[at:at + 496]):
            sys.exit("B-tree page at %d does not match [MS-PST] 2.2.2.7.1" % at)
        pages.append(at)
        c_ent, _, cb_ent, level = d[at + 488:at + 492]
        for k in range(c_ent):
            e = at + cb_ent * k
            if level > 0:
                stack.append(struct.unpack_from("<Q", d, e + 16)[0])
            elif t[0] == 0x80:
                bid, ib, cb = struct.unpack_from("<QQH", d, e)
                tr = trailer(ib, cb)
                got = struct.unpack_from("<HHIQ", d, tr)
                if got[0] != cb or got[2] != crc(d[ib:ib + cb]) or got[3] != bid:
                    sys.exit("block 0x%X at %d does not match [MS-PST] 2.2.2.8.1" % (bid, ib))
                blocks.append((ib, cb))
    return pages, blocks

if __name__ == "__main__":
    main()
