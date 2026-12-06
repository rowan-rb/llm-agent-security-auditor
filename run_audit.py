import argparse
import json
from pathlib import Path
import auditor_bootstrap  # noqa: F401
from auditor import audit_mcp_file
from engine import scan_python_project
from gate import evaluate_gate
from models import Finding


def run_full_audit(target_dir: Path, fail_on: str = "high") -> tuple[bool, dict]:
    findings: list[Finding] = []
    findings.extend(scan_python_project(target_dir))

    for cfg_path in sorted(target_dir.rglob("*mcp*.json")) + sorted(target_dir.rglob("*mcp*.yaml")) + sorted(target_dir.rglob("*mcp*.yml")):
        findings.extend(audit_mcp_file(cfg_path))

    return evaluate_gate(findings, fail_on=fail_on)


def render_markdown_summary(report: dict, target: str) -> str:
    lines = [
        "# LLM Agent Security Audit Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Gate Status:** `{'PASSED' if report['gate_passed'] else 'BLOCKED'}` (threshold: `{report['fail_on']}`)",
        f"- **Total Findings:** `{report['total_findings']}` | **Blocking:** `{report['blocking_findings']}`",
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No security findings detected.")
        return "\n".join(lines) + "\n"

    lines.append("| Rule ID | Severity | OWASP Agentic 2026 | CWE | Location | Summary |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
    for f in report["findings"]:
        loc = f"`{f['file_path']}:{f['line_number']}`"
        lines.append(
            f"| `{f['rule_id']}` | **{f['severity']}** | {f['owasp_agentic_2026']} | `{f['cwe_id']}` | {loc} | {f['summary']} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Static & Taint Security Auditor for LLM Agents")
    parser.add_argument("--target", required=True, help="Directory or file to scan")
    parser.add_argument("--out", default="outputs/audit_report.json", help="Output JSON report path")
    parser.add_argument("--md-out", default="outputs/audit_report.md", help="Output Markdown report path")
    parser.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    args = parser.parse_args()

    target_path = Path(args.target)
    passed, report = run_full_audit(target_path, fail_on=args.fail_on)

    out_json = Path(args.out)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")

    out_md = Path(args.md_out)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(render_markdown_summary(report, str(target_path)), encoding="utf-8")

    print(f"Audit complete | gate_passed={passed} | total={report['total_findings']} | blocking={report['blocking_findings']}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
