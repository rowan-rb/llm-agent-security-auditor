from models import RuleMetadata, Severity

RULE_REGISTRY: dict[str, RuleMetadata] = {
    "AGT-TAINT-001": RuleMetadata(
        rule_id="AGT-TAINT-001",
        title="Untrusted Agent Input Reaches Command Execution Sink",
        default_severity=Severity.CRITICAL,
        category="Command & Code Injection",
        owasp_agentic_2026="ASI01:2026 Agent Goal & Prompt Hijacking",
        cwe_id="CWE-78",
        description="Tainted data from user prompts, RAG documents, or tool outputs flows into subprocess/os.system/eval/exec without sanitization.",
        remediation="Never pass LLM or RAG outputs directly into shell commands or dynamic code evaluation; use strict allowlisted tool schemas and parameterized APIs.",
    ),
    "AGT-TAINT-002": RuleMetadata(
        rule_id="AGT-TAINT-002",
        title="Tainted Agent Output Flows into Arbitrary File Write",
        default_severity=Severity.HIGH,
        category="Unsafe Tool & File Boundary",
        owasp_agentic_2026="ASI02:2026 Tool Misuse & Exploitation",
        cwe_id="CWE-22",
        description="Untrusted agent or retrieval content controls file paths or file write operations across workspace boundaries.",
        remediation="Resolve paths against an isolated sandbox root and reject traversal or unapproved file extensions.",
    ),
    "AGT-TAINT-003": RuleMetadata(
        rule_id="AGT-TAINT-003",
        title="Tainted Secret or Context Exfiltration via Network / MCP Call",
        default_severity=Severity.CRITICAL,
        category="Sensitive Data Exfiltration",
        owasp_agentic_2026="ASI06:2026 Sensitive Information Disclosure",
        cwe_id="CWE-200",
        description="Data tainted by untrusted instructions or sensitive environment secrets flows into outbound HTTP requests or external MCP tool calls.",
        remediation="Enforce egress allowlists, redact secrets before tool invocation, and require human-in-the-loop approval for external network sinks.",
    ),
    "AGT-PROMPT-004": RuleMetadata(
        rule_id="AGT-PROMPT-004",
        title="Direct String Interpolation of Untrusted Input into System Prompt",
        default_severity=Severity.HIGH,
        category="Prompt Injection",
        owasp_agentic_2026="ASI01:2026 Agent Goal & Prompt Hijacking",
        cwe_id="CWE-74",
        description="User input, RAG chunks, or external tool outputs are concatenated directly into privileged system instructions.",
        remediation="Separate system instructions from untrusted context using structured message roles and explicit trust delimiters.",
    ),
    "MCP-SEC-001": RuleMetadata(
        rule_id="MCP-SEC-001",
        title="Hardcoded Credential or API Secret in MCP Server Configuration",
        default_severity=Severity.CRITICAL,
        category="MCP Configuration",
        owasp_agentic_2026="ASI03:2026 Identity & Privilege Abuse",
        cwe_id="CWE-798",
        description="Plaintext API keys, tokens, or passwords are embedded in MCP server environment definitions.",
        remediation="Inject secrets dynamically via OS/vault secret references (${ENV_VAR}) and rotate exposed keys.",
    ),
    "MCP-SEC-002": RuleMetadata(
        rule_id="MCP-SEC-002",
        title="Unauthenticated or Unencrypted MCP Transport Endpoint",
        default_severity=Severity.HIGH,
        category="MCP Configuration",
        owasp_agentic_2026="ASI07:2026 Insecure Inter-Agent & MCP Communication",
        cwe_id="CWE-306",
        description="Remote MCP server uses plaintext HTTP or omits authentication headers/tokens.",
        remediation="Require HTTPS/TLS and mutual or token-based authentication on all non-local MCP servers.",
    ),
    "MCP-SEC-003": RuleMetadata(
        rule_id="MCP-SEC-003",
        title="Over-Broad Wildcard Tool Permissions in MCP Server",
        default_severity=Severity.HIGH,
        category="MCP Configuration",
        owasp_agentic_2026="ASI02:2026 Tool Misuse & Exploitation",
        cwe_id="CWE-250",
        description="MCP server grants wildcard ('*' or 'all') tool permissions, violating least privilege.",
        remediation="Explicitly allowlist only the minimum required read/write tools per agent role.",
    ),
}


def get_rule(rule_id: str) -> RuleMetadata:
    return RULE_REGISTRY[rule_id]
