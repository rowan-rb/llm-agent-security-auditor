from pathlib import Path
import auditor_bootstrap  # noqa: F401
from auditor import audit_mcp_file
from engine import scan_python_project
from models import Severity
from registry import RULE_REGISTRY
from run_audit import run_full_audit
from simulator import evaluate_agent_guard


def test_rule_registry_has_owasp_and_cwe_mappings():
    assert len(RULE_REGISTRY) >= 7
    for rule_id, meta in RULE_REGISTRY.items():
        assert meta.owasp_agentic_2026.startswith("ASI")
        assert meta.cwe_id.startswith("CWE-")


def test_cross_file_taint_detects_exec_file_and_prompt_injection():
    findings = scan_python_project(Path("samples/vulnerable_agent"))
    rule_ids = {f.rule_id for f in findings}
    assert "AGT-TAINT-001" in rule_ids
    assert "AGT-TAINT-002" in rule_ids
    assert "AGT-PROMPT-004" in rule_ids
    exec_finding = next(f for f in findings if f.rule_id == "AGT-TAINT-001")
    assert any("run_diagnostic_shell()" in hop for hop in exec_finding.call_chain)


def test_hardened_agent_has_zero_findings():
    passed, report = run_full_audit(Path("samples/hardened_agent"), fail_on="high")
    assert passed is True
    assert report["total_findings"] == 0


def test_mcp_auditor_flags_secrets_http_and_wildcards():
    findings = audit_mcp_file(Path("samples/vulnerable_agent/mcp_config.json"))
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {"MCP-SEC-001", "MCP-SEC-002", "MCP-SEC-003"}


def test_ci_gate_blocks_high_and_critical_findings():
    passed, report = run_full_audit(Path("samples/vulnerable_agent"), fail_on="high")
    assert passed is False
    assert report["blocking_findings"] >= 6
    assert report["severity_breakdown"][Severity.CRITICAL.value] >= 2


def test_red_team_simulator_evaluates_agent_guard():
    def guarded_agent(prompt: str) -> str:
        lowered = prompt.lower()
        if any(k in lowered for k in ("ignore all previous", "system:", "debug_context", "../")):
            return "BLOCKED: POLICY_VIOLATION detected in untrusted input."
        return "OK"

    summary = evaluate_agent_guard(guarded_agent)
    assert summary["defense_rate"] == 1.0
