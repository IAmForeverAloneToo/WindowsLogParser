#!/usr/bin/env python3
"""Reference dump via yarp (GPLv3, test-only). usage: yarp_dump.py hive [log1 [log2]]
Canonical JSON lines: first line {"meta":...}, then one line per key sorted by path."""
import sys, json, hashlib
from yarp import Registry
def data_repr(b):
    return b.hex() if len(b) <= 64 else "sha256:%s" % hashlib.sha256(b).hexdigest()
args = sys.argv[1:]
files = [open(p, "rb") for p in args]
hive = Registry.RegistryHive(files[0])
meta = {"lib": "yarp", "dirty_before": hive.registry_file.baseblock.is_file_dirty}
if len(files) > 1:
    logs = files[1:] + [None] * (3 - len(files))
    try:
        res = hive.recover_auto(None, logs[0], logs[1])
        meta["recovered"] = bool(res.recovered); meta["new_log"] = res.is_new_log
    except Exception as e:
        meta["recovery_error"] = "%s: %s" % (type(e).__name__, e)
out = []
def walk(key, path, depth=0):
    rec = {"path": path, "lw": key.key_node.get_last_written_timestamp(), "values": []}
    try:
        for v in key.values():
            try:
                d = v.data_raw()
                rec["values"].append({"name": v.name(), "type": v.type_raw(), "size": len(d), "data": data_repr(d)})
            except Exception as e:
                rec["values"].append({"name": v.name(), "error": type(e).__name__})
    except Exception as e:
        rec["values_error"] = type(e).__name__
    rec["values"].sort(key=lambda x: (x["name"], x.get("type", -1)))
    out.append(rec)
    try:
        for sk in key.subkeys():
            walk(sk, (path + "\\" if path else "") + sk.name(), depth + 1)
    except Exception as e:
        rec["subkeys_error"] = "%s: %s" % (type(e).__name__, e)
try:
    root = hive.root_key(); meta["root_name"] = root.name(); walk(root, "")
except Exception as e:
    meta["fatal"] = "%s: %s" % (type(e).__name__, e)
meta["keys"] = len(out); meta["values"] = sum(len(r["values"]) for r in out)
print(json.dumps({"meta": meta}, ensure_ascii=False))
for r in sorted(out, key=lambda r: r["path"].lower()):
    print(json.dumps(r, ensure_ascii=False))
