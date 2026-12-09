"""Run a command and report its peak resident memory (Linux/macOS; test tooling only).
usage: python -I tools/peak_rss.py <max-MiB> -- <command...>
Exits nonzero if the command fails with status other than 0 or 3, or if peak RSS exceeds max-MiB."""
import resource
import subprocess
import sys

limit = float(sys.argv[1])
cmd = sys.argv[sys.argv.index("--") + 1:]
rc = subprocess.run(cmd).returncode
kib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
mib = kib / 1024 if sys.platform != "darwin" else kib / 1024 / 1024
print("exit=%d peak_rss_mib=%.1f limit_mib=%.0f" % (rc, mib, limit))
sys.exit(1 if rc not in (0, 3) or mib > limit else 0)
