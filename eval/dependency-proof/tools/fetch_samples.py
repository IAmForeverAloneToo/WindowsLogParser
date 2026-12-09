#!/usr/bin/env python3
"""Fetch the pinned public samples used by the CI cases and verify SHA-256.
Samples are downloaded into <dest>; nothing here is committed to the repo.
usage: fetch_samples.py <dest>"""
import sys, os, hashlib, urllib.request, lzma
RAW = "https://raw.githubusercontent.com/%s/%s/%s"
MFT = ("omerbenamram/mft", "45ec1a8d2b22752d5e2b0f45f4407abcf1538edc")
YARP = ("msuhanov/yarp", "125729d78cc1a72cda47e8e5d8ead260ee46a46c")
REGIPY = ("mkorman90/regipy", "c6de929abc37d8315d1c31aba5e937db636f3303")
# (repo, path, local name, sha256 of the downloaded bytes, xz-decompress?)
SAMPLES = [
 (MFT, "samples/MFT", "omer-MFT", "c78f4968345b70783fbf6573d86c4bf300295ae26ddde4033dd1037b802e13c1", False),
 (MFT, "samples/ntfs1-gen2.MFT", "omer-ntfs1-gen2.MFT", "e9be4a7634de8c453b16542f11e9de671c23497a0d7459e13d10564f462a6384", False),
 (MFT, "testdata/win11/system.MFT", "bart-win11-system.MFT", "c2cff41973b12243fe63900cdc2b02bbd0479350b44fc652437e1fcb17ead403", False),
 (YARP, "hives_for_tests/NewDirtyHive1/NewDirtyHive", "NewDirtyHive", "1249ab3e9eb0612e83215ab5777d7d57abf6e3eb036917e825c948941b9581f6", False),
 (YARP, "hives_for_tests/NewDirtyHive1/NewDirtyHive.LOG1", "NewDirtyHive.LOG1", "c44a21f784217cff1a47448c5f309d39b3640209c7a593f434b53d05368d7c31", False),
 (YARP, "hives_for_tests/NewDirtyHive1/NewDirtyHive.LOG2", "NewDirtyHive.LOG2", "3be27df83ae3a9b62da2cc3f908c8a9e278c6f95eb659318b71b61a99997d81c", False),
 (YARP, "hives_for_tests/NewDirtyHive1/RecoveredHive_Windows10", "RecoveredHive_Windows10", "3f726f06d800b416a6c9bc857066e47aadb1c3afd296e872fc1b20ca811dcdcf", False),
 (YARP, "hives_for_tests/UnicodeHive", "UnicodeHive", "020577484426d9a7e69993152db7cffbcd0291bda75985504ebbb720e098275d", False),
 (YARP, "hives_for_tests/MultiSzHive", "MultiSzHive", "660056c457d89fa0109d9b0eba125e30cb9d03c16794fe1673dd23048c66bca9", False),
 (YARP, "hives_for_tests/BigDataHive", "BigDataHive", "e8cdd62bd816aaede3404314ce5f6710c03c4538b1481da597462d01539e0617", False),
 (REGIPY, "regipy_tests/data/transactions_NTUSER.DAT.xz", "tx_NTUSER.DAT", "c1d2e899316ac133ff55b148efedb97a45ef044c3b0e367b40c15de81f4d67ad", True),
 (REGIPY, "regipy_tests/data/transactions_ntuser.dat.log1.xz", "tx_NTUSER.DAT.LOG1", "9d59a4bb625168b7483e3d4a1d7d1fd95543d0e77e1f4be791337f3d8bd402ac", True),
 (REGIPY, "regipy_tests/data/transactions_ntuser.dat.log2.xz", "tx_NTUSER.DAT.LOG2", "6e9b3099069c75dc818d6f6078edec9d57f27ec241693bca961642ddc2f0fb07", True),
]
dest = sys.argv[1]; os.makedirs(dest, exist_ok=True); bad = 0
for (repo, rev), path, name, sha, xz in SAMPLES:
    url = RAW % (repo, rev, path)
    with urllib.request.urlopen(url, timeout=120) as r:
        data = r.read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha:
        print("HASH MISMATCH", url, got); bad += 1; continue
    if xz:
        data = lzma.decompress(data)
    with open(os.path.join(dest, name), "wb") as f:
        f.write(data)
    print("ok", name, sha)
sys.exit(1 if bad else 0)
