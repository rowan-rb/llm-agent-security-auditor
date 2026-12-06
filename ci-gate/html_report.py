import html
import auditor_bootstrap  # noqa: F401
from models import Finding


def render_html_report(report: dict, findings: list[Finding], target: str) -> str:
    gate_badge = "PASSED" if report.get("gate_passed") else "BLOCKED"
    badge_color = "#16a34a" if report.get("gate_passed") else "#dc2626"

    rows_html = []
    for f in findings:
        chain_str = html.escape(" -> ".join(f.call_chain)) if f.call_chain else "-"
        rows_html.append(
            "<tr>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td><strong>{html.escape(f.severity.value)}</strong></td>"
            f"<td>{html.escape(f.owasp_agentic_2026)}</td>"
            f"<td><code>{html.escape(f.cwe_id)}</code></td>"
            f"<td><code>{html.escape(f.file_path)}:{f.line_number}</code></td>"
            f"<td><code>{chain_str}</code></td>"
            f"<td>{html.escape(f.summary)}<br><small><em>Fix:</em> {html.escape(f.remediation)}</small></td>"
            "</tr>"
        )

    table_body = "\n".join(rows_html) if rows_html else '<tr><td colspan="7">No security findings detected.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>LLM Agent Security Audit Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 2rem; color: #0f172a; background: #f8fafc; }}
    .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 1.5rem; margin-bottom: 1.5rem; }}
    .badge {{ display: inline-block; padding: 0.25rem 0.65rem; border-radius: 4px; color: #fff; font-weight: bold; background: {badge_color}; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; font-size: 0.9rem; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.6rem; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>LLM Agent Security Audit Report</h1>
    <p><strong>Target:</strong> <code>{html.escape(target)}</code></p>
    <p><strong>CI Gate:</strong> <span class="badge">{gate_badge}</span> (fail-on: <code>{html.escape(str(report.get("fail_on", "HIGH")))}</code>)</p>
    <p><strong>Total Findings:</strong> {report.get("total_findings", 0)} | <strong>Blocking:</strong> {report.get("blocking_findings", 0)}</p>
  </div>
  <table>
    <thead>
      <tr>
        <th>Rule</th>
        <th>Severity</th>
        <th>OWASP Agentic 2026</th>
        <th>CWE</th>
        <th>Location</th>
        <th>Flow / Call Chain</th>
        <th>Summary &amp; Remediation</th>
      </tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
</body>
</html>
"""
