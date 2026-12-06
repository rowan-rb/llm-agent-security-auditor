import ast
from typing import Callable, Optional
import auditor_bootstrap  # noqa: F401
from models import Finding
from registry import get_rule


def scan_sandbox_and_runtime_risks(
    node: ast.Call,
    callee: str,
    rel_str: str,
    scope_name: str,
    tainted: dict[str, str],
    expr_uses_tainted: Callable[[ast.AST], Optional[str]],
) -> list[Finding]:
    findings: list[Finding] = []

    # 1. subprocess.* with shell=True
    if callee.startswith("subprocess."):
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                meta = get_rule("AGT-TAINT-001")
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=f"Subprocess Invocation with shell=True ({callee})",
                        severity=meta.default_severity,
                        category="Command Injection & Sandbox Escape",
                        owasp_agentic_2026=meta.owasp_agentic_2026,
                        cwe_id=meta.cwe_id,
                        file_path=rel_str,
                        line_number=node.lineno,
                        source="kwargs.shell=True",
                        sink=callee,
                        call_chain=[f"{scope_name}()", f"{callee}(shell=True)"],
                        summary=f"'{callee}' runs with shell=True, enabling shell metacharacter injection.",
                        remediation="Use argument lists with shell=False and validate all command arguments.",
                    )
                )

    # 2. Unsafe YAML deserialization (yaml.load without SafeLoader)
    if callee == "yaml.load":
        has_safe_loader = False
        for kw in node.keywords:
            if kw.arg == "Loader" and "SafeLoader" in ast.dump(kw.value):
                has_safe_loader = True
        if len(node.args) >= 2 and "SafeLoader" in ast.dump(node.args[1]):
            has_safe_loader = True
        if not has_safe_loader:
            meta = get_rule("AGT-TAINT-001")
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title="Unsafe yaml.load Without SafeLoader",
                    severity=meta.default_severity,
                    category="Insecure Deserialization",
                    owasp_agentic_2026="ASI02:2026 Tool Misuse & Exploitation",
                    cwe_id="CWE-502",
                    file_path=rel_str,
                    line_number=node.lineno,
                    source="untrusted_yaml_input",
                    sink="yaml.load",
                    call_chain=[f"{scope_name}()", "yaml.load()"],
                    summary="yaml.load() is called without SafeLoader, allowing arbitrary object instantiation.",
                    remediation="Use yaml.safe_load() or pass Loader=yaml.SafeLoader explicitly.",
                )
            )

    # 3. Predictable temporary file creation (tempfile.mktemp)
    if callee == "tempfile.mktemp":
        meta = get_rule("AGT-TAINT-002")
        findings.append(
            Finding(
                rule_id=meta.rule_id,
                title="Predictable Temp Path via tempfile.mktemp",
                severity=meta.default_severity,
                category="Insecure Temporary File",
                owasp_agentic_2026=meta.owasp_agentic_2026,
                cwe_id="CWE-377",
                file_path=rel_str,
                line_number=node.lineno,
                source="tempfile.mktemp",
                sink="temp_file_path",
                call_chain=[f"{scope_name}()", "tempfile.mktemp()"],
                summary="tempfile.mktemp() creates predictable paths vulnerable to race/symlink attacks.",
                remediation="Use tempfile.NamedTemporaryFile or tempfile.mkstemp inside an isolated directory.",
            )
        )

    # 4. os.environ passed directly into outbound network or tool calls
    if callee.endswith((".invoke", ".ainvoke", ".stream", ".post", ".get", ".call_tool")):
        for arg in list(node.args) + [kw.value for kw in node.keywords]:
            dumped = ast.dump(arg)
            if "environ" in dumped:
                hit = expr_uses_tainted(arg) or "os.environ"
                origin = tainted.get(hit, hit)
                meta = get_rule("AGT-TAINT-003")
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=f"Environment Variables Passed into Execution/Egress Call ({callee})",
                        severity=meta.default_severity,
                        category="Sensitive Data Exfiltration",
                        owasp_agentic_2026=meta.owasp_agentic_2026,
                        cwe_id=meta.cwe_id,
                        file_path=rel_str,
                        line_number=node.lineno,
                        source=origin,
                        sink=callee,
                        call_chain=[origin, f"{scope_name}()", callee],
                        summary=f"Environment state '{origin}' is passed into '{callee}', risking secret exposure.",
                        remediation="Filter and explicitly allowlist only non-secret fields before invoking external chains or tools.",
                    )
                )
                break

    return findings
