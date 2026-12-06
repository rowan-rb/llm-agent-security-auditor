from pathlib import Path
import auditor_bootstrap  # noqa: F401
from models import Finding, Severity

SARIF_LEVEL_MAP = {
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}


def findings_to_sarif(findings: list[Finding], tool_name: str = "llm-agent-security-auditor", version: str = "1.0.0") -> dict:
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []

    for f in findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f"{f.summary} | OWASP: {f.owasp_agentic_2026} | CWE: {f.cwe_id}"},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP[f.severity]},
                "properties": {
                    "category": f.category,
                    "owasp_agentic_2026": f.owasp_agentic_2026,
                    "cwe_id": f.cwe_id,
                    "severity": f.severity.value,
                    "remediation": f.remediation,
                },
            }

        artifact_uri = Path(f.file_path).as_posix()
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP[f.severity],
                "message": {
                    "text": f"{f.summary} Remediation: {f.remediation}",
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": max(1, f.line_number)},
                        }
                    }
                ],
                "properties": {
                    "source": f.source,
                    "sink": f.sink,
                    "call_chain": f.call_chain,
                    "owasp_agentic_2026": f.owasp_agentic_2026,
                    "cwe_id": f.cwe_id,
                    "ground_truth": f.ground_truth,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": version,
                        "informationUri": "https://github.com/rowan-rb/llm-agent-security-auditor",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
