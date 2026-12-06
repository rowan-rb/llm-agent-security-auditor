import argparse
import json
from pathlib import Path
import auditor_bootstrap  # noqa: F401
from models import Finding, Severity

SEVERITY_ORDER = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def evaluate_gate(findings: list[Finding], fail_on: str = "high") -> tuple[bool, dict]:
    threshold = SEVERITY_ORDER[Severity(fail_on.upper())]
    blocking = [f for f in findings if SEVERITY_ORDER[f.severity] >= threshold]
    passed = len(blocking) == 0

    by_severity = {sev.value: 0 for sev in Severity}
    for f in findings:
        by_severity[f.severity.value] += 1

    report = {
        "gate_passed": passed,
        "fail_on": fail_on.upper(),
        "total_findings": len(findings),
        "blocking_findings": len(blocking),
        "severity_breakdown": by_severity,
        "findings": [f.model_dump(mode="json") for f in findings],
    }
    return passed, report


def main() -> int:
    parser = argparse.ArgumentParser(description="CI security gate for agent audit findings")
    parser.add_argument("--input", required=True, help="JSON file containing list of findings")
    parser.add_argument("--out", required=True, help="Output JSON report path")
    parser.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    args = parser.parse_args()

    raw_items = json.loads(Path(args.input).read_text(encoding="utf-8"))
    findings = [Finding.model_validate(item) for item in raw_items]
    passed, report = evaluate_gate(findings, fail_on=args.fail_on)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
