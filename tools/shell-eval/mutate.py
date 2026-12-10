"""Write N damaged copies of every file in a sample tree (test tooling only).

usage: python -I tools/shell-eval/mutate.py <sample tree> <out dir> <N>

Copy i of each file goes to <out>/m<i>/<same relative path>, so WLP still
recognises it by name. Copies cycle through three kinds of damage: a
truncation at a random length, four random bytes replaced, and a run of four
0xFF bytes. The random generator is seeded, so the tree is the same on every
run and every platform. CI runs WLP on it to show that damaged Prefetch, LNK,
jump list and Recycle Bin files end as errors in bounded time, never a hang or
a crash, and that every event still matches the bytes (tools/verify_output.py).
"""
import os, random, sys
src, dst, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
rng = random.Random(20261210)
count = 0
for root, _, files in os.walk(src):
    for f in files:
        p = os.path.join(root, f)
        data = open(p, 'rb').read()
        if not data:
            continue
        rel = os.path.relpath(p, src)
        for i in range(n):
            b = bytearray(data)
            k = i % 3
            if k == 0:
                b = b[:rng.randrange(len(b))]
            elif k == 1:
                for _ in range(4):
                    b[rng.randrange(len(b))] = rng.randrange(256)
            else:
                at = rng.randrange(len(b))
                b[at:at + 4] = b'\xff' * len(b[at:at + 4])
            d = os.path.join(dst, f"m{i:02d}", os.path.dirname(rel))
            os.makedirs(d, exist_ok=True)
            open(os.path.join(d, os.path.basename(rel)), 'wb').write(bytes(b))
            count += 1
print(count)
