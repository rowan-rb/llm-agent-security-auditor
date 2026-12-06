import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MODULES = [
    ROOT,
    ROOT / "taint-core",
    ROOT / "mcp-auditor",
    ROOT / "rule-engine",
    ROOT / "ci-gate",
    ROOT / "red-team",
    ROOT / "dynamic-scanner",
]

for mod in MODULES:
    s = str(mod)
    if s not in sys.path:
        sys.path.insert(0, s)
