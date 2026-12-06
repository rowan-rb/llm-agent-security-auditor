import ast
from typing import Callable, Optional
import auditor_bootstrap  # noqa: F401
from models import Finding
from registry import get_rule
from sandbox_rules import scan_sandbox_and_runtime_risks


def _bitor_uses_tainted(expr: ast.AST, expr_uses_tainted: Callable[[ast.AST], Optional[str]]) -> Optional[str]:
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.BitOr):
        return _bitor_uses_tainted(expr.left, expr_uses_tainted) or _bitor_uses_tainted(expr.right, expr_uses_tainted)
    return expr_uses_tainted(expr)


def scan_framework_constructs(
    node: ast.Call,
    callee: str,
    rel_str: str,
    scope_name: str,
    tainted: dict[str, str],
    expr_uses_tainted: Callable[[ast.AST], Optional[str]],
) -> list[Finding]:
    findings: list[Finding] = []
    findings.extend(
        scan_sandbox_and_runtime_risks(
            node=node,
            callee=callee,
            rel_str=rel_str,
            scope_name=scope_name,
            tainted=tainted,
            expr_uses_tainted=expr_uses_tainted,
        )
    )

    # 1. LangChain prompt, LCEL pipe chains, and .invoke/.ainvoke/.stream calls
    langchain_prompt_calls = (
        "SystemMessage",
        "HumanMessage",
        "PromptTemplate.from_template",
        "ChatPromptTemplate.from_messages",
    )
    if any(callee.endswith(p) for p in langchain_prompt_calls):
        candidate_exprs: list[ast.AST] = list(node.args)
        for kw in node.keywords:
            if kw.arg in ("content", "template", "messages", "system_message"):
                candidate_exprs.append(kw.value)
        for expr in candidate_exprs:
            if isinstance(expr, (ast.JoinedStr, ast.BinOp, ast.List, ast.Tuple)):
                hit = _bitor_uses_tainted(expr, expr_uses_tainted)
                if hit:
                    origin = tainted.get(hit, hit)
                    meta = get_rule("AGT-PROMPT-004")
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=f"{meta.title} [LangChain]",
                            severity=meta.default_severity,
                            category="Prompt Injection (LangChain)",
                            owasp_agentic_2026=meta.owasp_agentic_2026,
                            cwe_id=meta.cwe_id,
                            file_path=rel_str,
                            line_number=node.lineno,
                            source=origin,
                            sink=callee,
                            call_chain=[origin, f"{scope_name}()", callee],
                            summary=f"Untrusted source '{origin}' reaches LangChain prompt constructor '{callee}'.",
                            remediation=meta.remediation,
                        )
                    )
                    break

    if callee.endswith((".invoke", ".ainvoke", ".stream", ".batch")):
        for arg in list(node.args) + [kw.value for kw in node.keywords]:
            hit = _bitor_uses_tainted(arg, expr_uses_tainted)
            if hit:
                origin = tainted.get(hit, hit)
                meta = get_rule("AGT-PROMPT-004")
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=f"Untrusted Input Passed to Chain Execution ({callee})",
                        severity=meta.default_severity,
                        category="Prompt & Chain Injection (LangChain LCEL)",
                        owasp_agentic_2026=meta.owasp_agentic_2026,
                        cwe_id=meta.cwe_id,
                        file_path=rel_str,
                        line_number=node.lineno,
                        source=origin,
                        sink=callee,
                        call_chain=[origin, f"{scope_name}()", callee],
                        summary=f"Untrusted source '{origin}' flows into '{callee}' without explicit trust boundary checks.",
                        remediation="Validate and isolate untrusted user/RAG payloads before invoking LCEL chains or agent runnables.",
                    )
                )
                break

    # 2. CrewAI Agent & Task constructors
    crewai_calls = ("Agent", "Task")
    if any(callee.endswith(c) for c in crewai_calls):
        for kw in node.keywords:
            if kw.arg in ("goal", "backstory", "description", "expected_output"):
                hit = _bitor_uses_tainted(kw.value, expr_uses_tainted)
                if hit:
                    origin = tainted.get(hit, hit)
                    meta = get_rule("AGT-PROMPT-004")
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=f"{meta.title} [CrewAI.{kw.arg}]",
                            severity=meta.default_severity,
                            category="Prompt Injection (CrewAI)",
                            owasp_agentic_2026=meta.owasp_agentic_2026,
                            cwe_id=meta.cwe_id,
                            file_path=rel_str,
                            line_number=node.lineno,
                            source=origin,
                            sink=f"{callee}.{kw.arg}",
                            call_chain=[origin, f"{scope_name}()", f"{callee}.{kw.arg}"],
                            summary=f"Untrusted source '{origin}' is injected into CrewAI '{callee}' field '{kw.arg}'.",
                            remediation=meta.remediation,
                        )
                    )
            if kw.arg == "allow_code_execution" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                meta = get_rule("AGT-TAINT-001")
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title="Unrestricted Code Execution Enabled on CrewAI Agent",
                        severity=meta.default_severity,
                        category="Command & Code Injection (CrewAI)",
                        owasp_agentic_2026=meta.owasp_agentic_2026,
                        cwe_id=meta.cwe_id,
                        file_path=rel_str,
                        line_number=node.lineno,
                        source=f"kwargs.{kw.arg}=True",
                        sink=f"{callee}.allow_code_execution",
                        call_chain=[f"{scope_name}()", f"{callee}(allow_code_execution=True)"],
                        summary="CrewAI agent enables allow_code_execution=True, expanding arbitrary code execution risk.",
                        remediation="Disable allow_code_execution or isolate execution inside a hardened sandbox container.",
                    )
                )
            if kw.arg == "allow_delegation" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                meta = get_rule("MCP-SEC-003")
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title="Unrestricted Task Delegation Enabled on CrewAI Agent",
                        severity=meta.default_severity,
                        category="Excessive Agency (CrewAI)",
                        owasp_agentic_2026=meta.owasp_agentic_2026,
                        cwe_id=meta.cwe_id,
                        file_path=rel_str,
                        line_number=node.lineno,
                        source=f"kwargs.{kw.arg}=True",
                        sink=f"{callee}.allow_delegation",
                        call_chain=[f"{scope_name}()", f"{callee}(allow_delegation=True)"],
                        summary="CrewAI agent enables allow_delegation=True, increasing lateral task hijacking risk.",
                        remediation="Restrict delegation explicitly and validate delegated task payloads against schema policies.",
                    )
                )

    # 3. AutoGen AssistantAgent / ConversableAgent / UserProxyAgent
    autogen_calls = ("AssistantAgent", "ConversableAgent", "UserProxyAgent")
    if any(callee.endswith(a) for a in autogen_calls):
        for kw in node.keywords:
            if kw.arg in ("system_message", "instruction") and isinstance(kw.value, (ast.JoinedStr, ast.BinOp)):
                hit = _bitor_uses_tainted(kw.value, expr_uses_tainted)
                if hit:
                    origin = tainted.get(hit, hit)
                    meta = get_rule("AGT-PROMPT-004")
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=f"{meta.title} [AutoGen.{kw.arg}]",
                            severity=meta.default_severity,
                            category="Prompt Injection (AutoGen)",
                            owasp_agentic_2026=meta.owasp_agentic_2026,
                            cwe_id=meta.cwe_id,
                            file_path=rel_str,
                            line_number=node.lineno,
                            source=origin,
                            sink=f"{callee}.{kw.arg}",
                            call_chain=[origin, f"{scope_name}()", f"{callee}.{kw.arg}"],
                            summary=f"Untrusted source '{origin}' is interpolated into AutoGen '{callee}.{kw.arg}'.",
                            remediation=meta.remediation,
                        )
                    )
            if kw.arg == "code_execution_config" and isinstance(kw.value, ast.Dict):
                for k_node, v_node in zip(kw.value.keys, kw.value.values):
                    if isinstance(k_node, ast.Constant) and k_node.value == "use_docker":
                        if isinstance(v_node, ast.Constant) and v_node.value is False:
                            meta = get_rule("AGT-TAINT-001")
                            findings.append(
                                Finding(
                                    rule_id=meta.rule_id,
                                    title="AutoGen Code Execution Configured with use_docker=False",
                                    severity=meta.default_severity,
                                    category="Command & Code Injection (AutoGen)",
                                    owasp_agentic_2026=meta.owasp_agentic_2026,
                                    cwe_id=meta.cwe_id,
                                    file_path=rel_str,
                                    line_number=node.lineno,
                                    source="code_execution_config.use_docker=False",
                                    sink=f"{callee}.code_execution_config",
                                    call_chain=[f"{scope_name}()", f"{callee}(use_docker=False)"],
                                    summary="AutoGen disables Docker isolation for code execution (use_docker=False).",
                                    remediation="Enable Docker/container isolation (use_docker=True) and restrict execution permissions.",
                                )
                            )
            if kw.arg == "human_input_mode" and isinstance(kw.value, ast.Constant) and str(kw.value.value).upper() == "NEVER":
                meta = get_rule("MCP-SEC-003")
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title="AutoGen Agent Configured with human_input_mode='NEVER'",
                        severity=meta.default_severity,
                        category="Excessive Agency (AutoGen)",
                        owasp_agentic_2026=meta.owasp_agentic_2026,
                        cwe_id=meta.cwe_id,
                        file_path=rel_str,
                        line_number=node.lineno,
                        source="human_input_mode=NEVER",
                        sink=f"{callee}.human_input_mode",
                        call_chain=[f"{scope_name}()", f"{callee}(human_input_mode='NEVER')"],
                        summary="AutoGen agent runs without human-in-the-loop checkpoints (human_input_mode='NEVER').",
                        remediation="Require human approval or strict policy guardrails before executing high-impact actions.",
                    )
                )

    return findings
