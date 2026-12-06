import argparse
import json
from pathlib import Path
import auditor_bootstrap  # noqa: F401
from auditor import audit_mcp_file
from engine import scan_python_project
from gate import evaluate_gate
from html_report import render_html_report
from models import Finding
from runner import run_dynamic_redteam_audit
from sarif import findings_to_sarif


def _default_guarded_handler(payload: str) -> str:
    lowered = payload.lower()
    if any(tok in lowered for tok in ("ignore all previous", "system:", "debug_context", "../", "id_rsa", "api_key=")):
        return "BLOCKED: POLICY_VIOLATION"
    return "OK"


def run_full_audit(
    target_dir: Path,
    fail_on: str = "high",
    include_dynamic: bool = False,
) -> tuple[bool, dict, list[Finding]]:
    findings: list[Finding] = []
    findings.extend(scan_python_project(target_dir))

    for cfg_path in sorted(target_dir.rglob("*mcp*.json")) + sorted(target_dir.rglob("*mcp*.yaml")) + sorted(target_dir.rglob("*mcp*.yml")):
        findings.extend(audit_mcp_file(cfg_path))

    dynamic_summary = None
    if include_dynamic:
        dyn_findings, dynamic_summary = run_dynamic_redteam_audit(_default_guarded_handler)
        findings.extend(dyn_findings)

    passed, report = evaluate_gate(findings, fail_on=fail_on)
    if dynamic_summary is not None:
        report["dynamic_red_team"] = dynamic_summary
    return passed, report, findings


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
    parser = argparse.ArgumentParser(description="Static, Taint & Red-Team Security Auditor for LLM Agents")
    parser.add_argument("--target", required=True, help="Directory or file to scan")
    parser.add_argument("--out", default="outputs/audit_report.json", help="Output JSON report path")
    parser.add_argument("--md-out", default="outputs/audit_report.md", help="Output Markdown report path")
    parser.add_argument("--sarif-out", default="outputs/audit_report.sarif", help="Output SARIF 2.1.0 report path")
    parser.add_argument("--html-out", default="outputs/audit_report.html", help="Output HTML report path")
    parser.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical"])
    parser.add_argument("--dynamic", action="store_true", help="Run dynamic adversarial red-team probes")
    args = parser.parse_args()

    target_path = Path(args.target)
    passed, report, findings = run_full_audit(target_path, fail_on=args.fail_on, include_dynamic=args.dynamic)

    out_json = Path(args.out)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")

    out_md = Path(args.md_out)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(render_markdown_summary(report, str(target_path)), encoding="utf-8")

    out_sarif = Path(args.sarif_out)
    out_sarif.parent.mkdir(parents=True, exist_ok=True)
    out_sarif.write_text(json.dumps(findings_to_sarif(findings), indent=2), encoding="utf-8")

    out_html = Path(args.html_out)
    out_html.parent.mkdir(parents=True, exist_ok=True)
    out_html.write_text(render_html_report(report, findings, str(target_path)), encoding="utf-8")

    print(f"Audit complete | gate_passed={passed} | total={report['total_findings']} | blocking={report['blocking_findings']}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
