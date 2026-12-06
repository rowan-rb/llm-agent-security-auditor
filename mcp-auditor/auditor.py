import json
from pathlib import Path
from typing import Any
import yaml
import auditor_bootstrap  # noqa: F401
from models import Finding
from registry import get_rule

SUSPICIOUS_KEYS = ("api_key", "secret", "token", "password", "private_key")
HIGH_RISK_HOSTS = ("169.254.169.254", "metadata.google.internal", "0.0.0.0")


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
            val_str = str(v or "")
            if any(s in k.lower() for s in SUSPICIOUS_KEYS) and val_str and not val_str.startswith("${"):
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
            if "TLS_REJECT_UNAUTHORIZED" in k.upper() and val_str.strip() in ("0", "false", "False"):
                meta = get_rule("MCP-SEC-002")
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=f"TLS Certificate Verification Disabled in MCP Server ('{server_name}')",
                        severity=meta.default_severity,
                        category=meta.category,
                        owasp_agentic_2026=meta.owasp_agentic_2026,
                        cwe_id=meta.cwe_id,
                        file_path=path.name,
                        source=f"mcpServers.{server_name}.env.{k}",
                        sink=k,
                        call_chain=[f"mcpServers.{server_name}.env.{k}", k],
                        summary=f"Disabling TLS verification via '{k}={val_str}' exposes MCP traffic to MitM.",
                        remediation="Keep TLS certificate verification enabled and trust explicit internal CAs.",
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

        if any(h in url for h in HIGH_RISK_HOSTS):
            meta = get_rule("AGT-TAINT-003")
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=f"High-Risk Host or Cloud Metadata Target in MCP URL ('{server_name}')",
                    severity=meta.default_severity,
                    category="Server-Side Request / Metadata Exposure",
                    owasp_agentic_2026=meta.owasp_agentic_2026,
                    cwe_id=meta.cwe_id,
                    file_path=path.name,
                    source=f"mcpServers.{server_name}.url",
                    sink=url,
                    call_chain=[f"mcpServers.{server_name}.url", url],
                    summary=f"MCP URL '{url}' targets a wildcard bind address or cloud metadata/internal host.",
                    remediation="Restrict MCP server URLs to approved endpoints and block cloud metadata ranges.",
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

        cmd = str(cfg.get("command") or "")
        args_list = [str(a) for a in (cfg.get("args") or [])]
        joined_cmd = f"{cmd} {' '.join(args_list)}".strip()
        if ("npx" in cmd and "-y" in args_list) or any(tok in joined_cmd for tok in ("&&", "|", ";", "$(", "`")):
            meta = get_rule("AGT-TAINT-001")
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=f"Unpinned or Shell-Chained MCP Stdio Command ('{server_name}')",
                    severity=meta.default_severity,
                    category="MCP Execution Boundary",
                    owasp_agentic_2026="ASI02:2026 Tool Misuse & Exploitation",
                    cwe_id=meta.cwe_id,
                    file_path=path.name,
                    source=f"mcpServers.{server_name}.command",
                    sink=joined_cmd,
                    call_chain=[f"mcpServers.{server_name}.command", joined_cmd],
                    summary=f"MCP stdio command '{joined_cmd}' uses unpinned execution or shell chaining.",
                    remediation="Pin exact package versions and avoid shell metacharacters or unverified auto-install flags.",
                )
            )

    return findings
