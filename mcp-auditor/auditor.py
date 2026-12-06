import json
from pathlib import Path
from typing import Any
import yaml
import auditor_bootstrap  # noqa: F401
from models import Finding
from registry import get_rule

SUSPICIOUS_KEYS = ("api_key", "secret", "token", "password", "private_key")


def load_mcp_config(path: Path) -> dict[str, Any]:
    raw = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() in (".yaml", ".yml"):
        return yaml.safe_load(raw) or {}
    return json.loads(raw)


def audit_mcp_file(path: Path) -> list[Finding]:
    findings: list[Finding] = []
    data = load_mcp_config(path)
    servers = data.get("mcpServers") or data.get("servers") or {}

    for server_name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue

        env = cfg.get("env") or {}
        for k, v in env.items():
            if any(s in k.lower() for s in SUSPICIOUS_KEYS) and v and not str(v).startswith("${"):
                meta = get_rule("MCP-SEC-001")
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=f"{meta.title} ('{server_name}')",
                        severity=meta.default_severity,
                        category=meta.category,
                        owasp_agentic_2026=meta.owasp_agentic_2026,
                        cwe_id=meta.cwe_id,
                        file_path=path.name,
                        source=f"mcpServers.{server_name}.env.{k}",
                        sink="mcp_config",
                        call_chain=[f"mcpServers.{server_name}.env.{k}"],
                        summary=f"Environment key '{k}' in MCP server '{server_name}' contains a literal secret.",
                        remediation=meta.remediation,
                    )
                )

        url = str(cfg.get("url") or "")
        auth = cfg.get("auth") or cfg.get("headers")
        if url.startswith("http://") and not auth:
            meta = get_rule("MCP-SEC-002")
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=f"{meta.title} ('{server_name}')",
                    severity=meta.default_severity,
                    category=meta.category,
                    owasp_agentic_2026=meta.owasp_agentic_2026,
                    cwe_id=meta.cwe_id,
                    file_path=path.name,
                    source=f"mcpServers.{server_name}.url",
                    sink=url,
                    call_chain=[f"mcpServers.{server_name}.url", url],
                    summary=f"MCP endpoint '{url}' uses plaintext HTTP without authentication.",
                    remediation=meta.remediation,
                )
            )

        permissions = cfg.get("permissions") or cfg.get("allowed_tools") or []
        if "*" in permissions or "all" in permissions:
            meta = get_rule("MCP-SEC-003")
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=f"{meta.title} ('{server_name}')",
                    severity=meta.default_severity,
                    category=meta.category,
                    owasp_agentic_2026=meta.owasp_agentic_2026,
                    cwe_id=meta.cwe_id,
                    file_path=path.name,
                    source=f"mcpServers.{server_name}.permissions",
                    sink="*",
                    call_chain=[f"mcpServers.{server_name}.permissions", "*"],
                    summary=f"Wildcard tool permission on '{server_name}' grants unrestricted tool execution.",
                    remediation=meta.remediation,
                )
            )

    return findings
