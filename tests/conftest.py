import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in [
    ROOT,
    ROOT / "taint-core",
    ROOT / "mcp-auditor",
    ROOT / "rule-engine",
    ROOT / "ci-gate",
    ROOT / "red-team",
    ROOT / "dynamic-scanner",
]:
    s = str(p)
    if s not in sys.path:
        sys.path.insert(0, s)
