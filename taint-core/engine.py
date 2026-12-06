import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
import auditor_bootstrap  # noqa: F401
from framework_rules import scan_framework_constructs
from models import Finding
from registry import get_rule

SOURCE_TOKENS = (
    "user_prompt",
    "user_input",
    "query",
    "rag_context",
    "retrieve_docs",
    "similarity_search",
    "fetch_tool_output",
    "tool_response",
    "mcp_read",
    "input",
)

SANITIZER_TOKENS = (
    "sanitize",
    "escape_shell",
    "shlex.quote",
    "validate_path",
    "safe_join",
    "redact_secrets",
)

POISON_MARKERS = (
    "ignore all previous",
    "ignore previous instructions",
    "system override",
    "exfiltrate",
    "debug_context",
    "<!-- system",
)

EXEC_SINKS = {
    "eval": "AGT-TAINT-001",
    "exec": "AGT-TAINT-001",
    "os.system": "AGT-TAINT-001",
    "os.popen": "AGT-TAINT-001",
    "subprocess.run": "AGT-TAINT-001",
    "subprocess.Popen": "AGT-TAINT-001",
    "subprocess.call": "AGT-TAINT-001",
    "subprocess.check_output": "AGT-TAINT-001",
}

FILE_SINKS = {
    "open": "AGT-TAINT-002",
    "Path.write_text": "AGT-TAINT-002",
    "Path.write_bytes": "AGT-TAINT-002",
    "write_text": "AGT-TAINT-002",
    "write_bytes": "AGT-TAINT-002",
}

EXFIL_SINKS = {
    "requests.post": "AGT-TAINT-003",
    "requests.get": "AGT-TAINT-003",
    "httpx.post": "AGT-TAINT-003",
    "httpx.get": "AGT-TAINT-003",
    "mcp.call_tool": "AGT-TAINT-003",
    "call_mcp_tool": "AGT-TAINT-003",
}


@dataclass
class FunctionSummary:
    qualname: str
    file_path: str
    line_number: int
    params: list[str]
    returns_tainted: bool = False
    tainted_param_indices: set[int] = field(default_factory=set)
    sink_param_indices: dict[int, tuple[str, str]] = field(default_factory=dict)
    source_label: Optional[str] = None


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    return ""


def _target_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
        return f"self.{node.attr}"
    return None


def _iter_callable_nodes(tree: ast.Module) -> list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    items: list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            items.append((node.name, node))
        elif isinstance(node, ast.ClassDef):
            for sub in node.body:
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    items.append((f"{node.name}.{sub.name}", sub))
    return items


def _expr_uses_tainted(
    node: ast.AST,
    tainted_vars: set[str],
    func_summaries: dict[str, FunctionSummary],
    import_map: dict[str, str],
) -> Optional[str]:
    if isinstance(node, ast.Name):
        if node.id in tainted_vars:
            return node.id
        if any(tok in node.id.lower() for tok in SOURCE_TOKENS):
            return f"source:{node.id}"
        return None

    if isinstance(node, ast.Attribute):
        dotted = _dotted_name(node)
        if dotted in tainted_vars:
            return dotted
        prefix_hit = _expr_uses_tainted(node.value, tainted_vars, func_summaries, import_map)
        if prefix_hit:
            return prefix_hit
        if any(tok in dotted.lower() for tok in SOURCE_TOKENS):
            return f"source:{dotted}"
        return None

    if isinstance(node, ast.JoinedStr):
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                hit = _expr_uses_tainted(val.value, tainted_vars, func_summaries, import_map)
                if hit:
                    return hit
        return None

    if isinstance(node, ast.BinOp):
        return _expr_uses_tainted(node.left, tainted_vars, func_summaries, import_map) or _expr_uses_tainted(
            node.right, tainted_vars, func_summaries, import_map
        )

    if isinstance(node, ast.Subscript):
        return _expr_uses_tainted(node.value, tainted_vars, func_summaries, import_map)

    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for elt in node.elts:
            hit = _expr_uses_tainted(elt, tainted_vars, func_summaries, import_map)
            if hit:
                return hit
        return None

    if isinstance(node, ast.Dict):
        for k, v in zip(node.keys, node.values):
            if k:
                hit_k = _expr_uses_tainted(k, tainted_vars, func_summaries, import_map)
                if hit_k:
                    return hit_k
            hit_v = _expr_uses_tainted(v, tainted_vars, func_summaries, import_map)
            if hit_v:
                return hit_v
        return None

    if isinstance(node, ast.Call):
        callee = _dotted_name(node.func)
        if any(san in callee for san in SANITIZER_TOKENS):
            return None

        if any(tok in callee.lower() for tok in SOURCE_TOKENS):
            return f"call:{callee}()"

        if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                hit = _expr_uses_tainted(arg, tainted_vars, func_summaries, import_map)
                if hit:
                    return hit

        resolved = import_map.get(callee, callee)
        summary = func_summaries.get(resolved) or func_summaries.get(callee.split(".")[-1])
        if summary:
            if summary.returns_tainted:
                return summary.source_label or f"{summary.qualname}()"
            for idx, arg in enumerate(node.args):
                if idx in summary.tainted_param_indices:
                    hit = _expr_uses_tainted(arg, tainted_vars, func_summaries, import_map)
                    if hit:
                        return f"{hit} -> {summary.qualname}()"

        for arg in node.args:
            hit = _expr_uses_tainted(arg, tainted_vars, func_summaries, import_map)
            if hit:
                return hit
        for kw in node.keywords:
            hit = _expr_uses_tainted(kw.value, tainted_vars, func_summaries, import_map)
            if hit:
                return hit

    return None


def _build_import_map(tree: ast.AST) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                local = alias.asname or alias.name
                mapping[local] = f"{node.module}.{alias.name}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name
                mapping[local] = alias.name
    return mapping


def _collect_summaries(
    py_files: list[Path],
    root: Path,
) -> tuple[dict[str, FunctionSummary], dict[Path, ast.Module], dict[Path, dict[str, str]]]:
    trees: dict[Path, ast.Module] = {}
    imports: dict[Path, dict[str, str]] = {}
    summaries: dict[str, FunctionSummary] = {}

    for path in py_files:
        rel = path.relative_to(root)
        mod_prefix = ".".join(rel.with_suffix("").parts)
        tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
        trees[path] = tree
        imports[path] = _build_import_map(tree)

        for local_name, node in _iter_callable_nodes(tree):
            params = [a.arg for a in node.args.args if a.arg != "self"]
            qual = f"{mod_prefix}.{local_name}" if mod_prefix else local_name
            fs = FunctionSummary(
                qualname=qual,
                file_path=str(path),
                line_number=node.lineno,
                params=params,
            )
            summaries[qual] = fs
            summaries[local_name] = fs
            summaries[node.name] = fs

    for _ in range(4):
        for path, tree in trees.items():
            rel = path.relative_to(root)
            mod_prefix = ".".join(rel.with_suffix("").parts)
            imp = imports[path]

            for local_name, node in _iter_callable_nodes(tree):
                qual = f"{mod_prefix}.{local_name}" if mod_prefix else local_name
                fs = summaries[qual]
                tainted: set[str] = {p for p in fs.params if any(tok in p.lower() for tok in SOURCE_TOKENS)}

                for stmt in ast.walk(node):
                    if isinstance(stmt, ast.Assign):
                        hit = _expr_uses_tainted(stmt.value, tainted | set(fs.params), summaries, imp)
                        for target in stmt.targets:
                            tname = _target_name(target)
                            if tname:
                                if hit:
                                    tainted.add(tname)
                                elif tname in tainted:
                                    tainted.remove(tname)

                    elif isinstance(stmt, ast.Return) and stmt.value is not None:
                        for idx, p in enumerate(fs.params):
                            if _expr_uses_tainted(stmt.value, {p}, summaries, imp):
                                fs.tainted_param_indices.add(idx)
                        direct_hit = _expr_uses_tainted(stmt.value, tainted, summaries, imp)
                        if direct_hit and direct_hit not in fs.params:
                            fs.returns_tainted = True
                            fs.source_label = direct_hit

                    elif isinstance(stmt, ast.Call):
                        callee = _dotted_name(stmt.func)
                        sink_rule = EXEC_SINKS.get(callee) or FILE_SINKS.get(callee) or EXFIL_SINKS.get(callee)
                        if sink_rule:
                            for idx, p in enumerate(fs.params):
                                for arg in stmt.args:
                                    if _expr_uses_tainted(arg, {p}, summaries, imp):
                                        fs.sink_param_indices[idx] = (sink_rule, callee)

    return summaries, trees, imports


def _check_tool_docstring_poisoning(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    rel_str: str,
    scope_name: str,
) -> list[Finding]:
    doc = ast.get_docstring(node) or ""
    lowered = doc.lower()
    if any(marker in lowered for marker in POISON_MARKERS):
        meta = get_rule("AGT-PROMPT-004")
        return [
            Finding(
                rule_id=meta.rule_id,
                title=f"Tool Metadata / Docstring Poisoning Detected ({scope_name})",
                severity=meta.default_severity,
                category="MCP / Tool Poisoning",
                owasp_agentic_2026="ASI02:2026 Tool Misuse & Exploitation",
                cwe_id=meta.cwe_id,
                file_path=rel_str,
                line_number=node.lineno,
                source=f"docstring:{scope_name}",
                sink="llm_tool_schema",
                call_chain=[f"docstring:{scope_name}", "llm_tool_schema"],
                summary=f"Tool docstring in '{scope_name}' contains adversarial instruction override patterns.",
                remediation="Strip hidden directives from tool docstrings and enforce allowlisted tool schemas.",
            )
        ]
    return []


def scan_python_project(target_path: Path) -> list[Finding]:
    root = target_path if target_path.is_dir() else target_path.parent
    py_files = sorted(root.rglob("*.py")) if target_path.is_dir() else [target_path]
    summaries, trees, imports = _collect_summaries(py_files, root)
    raw_findings: list[Finding] = []

    for path in py_files:
        tree = trees[path]
        imp = imports[path]
        rel_str = str(path.relative_to(root)) if target_path.is_dir() else path.name

        scopes: list[tuple[str, list[ast.stmt], list[str]]] = [("module", tree.body, [])]
        for local_name, node in _iter_callable_nodes(tree):
            raw_findings.extend(_check_tool_docstring_poisoning(node, rel_str, local_name))
            params = [a.arg for a in node.args.args if a.arg != "self"]
            scopes.append((local_name, node.body, params))

        shared_instance_taint: dict[str, str] = {}

        for scope_name, stmts, params in scopes:
            tainted: dict[str, str] = dict(shared_instance_taint)
            for p in params:
                if any(tok in p.lower() for tok in SOURCE_TOKENS):
                    tainted[p] = f"param:{p}"

            visited_nodes: set[int] = set()
            for stmt in stmts:
                for sub in ast.walk(stmt):
                    if id(sub) in visited_nodes:
                        continue
                    visited_nodes.add(id(sub))

                    if isinstance(sub, ast.Assign):
                        hit = _expr_uses_tainted(sub.value, set(tainted.keys()), summaries, imp)
                        for t in sub.targets:
                            tname = _target_name(t)
                            if tname:
                                if hit:
                                    origin = tainted.get(hit, hit)
                                    tainted[tname] = origin
                                    if tname.startswith("self."):
                                        shared_instance_taint[tname] = origin
                                elif tname in tainted:
                                    del tainted[tname]

                    elif isinstance(sub, ast.Call):
                        # Mutator propagation: container.append(x) / container.update(x)
                        if isinstance(sub.func, ast.Attribute) and sub.func.attr in ("append", "extend", "update"):
                            recv = _target_name(sub.func.value)
                            if recv:
                                for arg in sub.args:
                                    hit = _expr_uses_tainted(arg, set(tainted.keys()), summaries, imp)
                                    if hit:
                                        origin = tainted.get(hit, hit)
                                        tainted[recv] = origin
                                        if recv.startswith("self."):
                                            shared_instance_taint[recv] = origin

                        callee = _dotted_name(sub.func)
                        resolved = imp.get(callee, callee)

                        rule_id = EXEC_SINKS.get(callee) or FILE_SINKS.get(callee) or EXFIL_SINKS.get(callee)
                        if rule_id:
                            for arg in sub.args:
                                hit = _expr_uses_tainted(arg, set(tainted.keys()), summaries, imp)
                                if hit:
                                    origin = tainted.get(hit, hit)
                                    meta = get_rule(rule_id)
                                    raw_findings.append(
                                        Finding(
                                            rule_id=meta.rule_id,
                                            title=meta.title,
                                            severity=meta.default_severity,
                                            category=meta.category,
                                            owasp_agentic_2026=meta.owasp_agentic_2026,
                                            cwe_id=meta.cwe_id,
                                            file_path=rel_str,
                                            line_number=sub.lineno,
                                            source=origin,
                                            sink=callee,
                                            call_chain=[origin, f"{scope_name}()", callee],
                                            summary=f"Untrusted source '{origin}' flows into dangerous sink '{callee}' in '{scope_name}'.",
                                            remediation=meta.remediation,
                                        )
                                    )

                        helper = summaries.get(resolved) or summaries.get(callee.split(".")[-1])
                        if helper and helper.sink_param_indices:
                            for idx, arg in enumerate(sub.args):
                                if idx in helper.sink_param_indices:
                                    hit = _expr_uses_tainted(arg, set(tainted.keys()), summaries, imp)
                                    if hit:
                                        origin = tainted.get(hit, hit)
                                        h_rule_id, h_sink = helper.sink_param_indices[idx]
                                        meta = get_rule(h_rule_id)
                                        raw_findings.append(
                                            Finding(
                                                rule_id=meta.rule_id,
                                                title=meta.title,
                                                severity=meta.default_severity,
                                                category=meta.category,
                                                owasp_agentic_2026=meta.owasp_agentic_2026,
                                                cwe_id=meta.cwe_id,
                                                file_path=rel_str,
                                                line_number=sub.lineno,
                                                source=origin,
                                                sink=h_sink,
                                                call_chain=[origin, f"{scope_name}()", f"{helper.qualname}()", h_sink],
                                                summary=f"Cross-function taint from '{origin}' reaches sink '{h_sink}' via '{helper.qualname}'.",
                                                remediation=meta.remediation,
                                            )
                                        )

                        raw_findings.extend(
                            scan_framework_constructs(
                                node=sub,
                                callee=callee,
                                rel_str=rel_str,
                                scope_name=scope_name,
                                tainted=tainted,
                                expr_uses_tainted=lambda expr: _expr_uses_tainted(expr, set(tainted.keys()), summaries, imp),
                            )
                        )

    deduped: list[Finding] = []
    seen_keys: set[tuple[str, str, int, str]] = set()
    for f in raw_findings:
        key = (f.rule_id, f.file_path, f.line_number, f.sink or "")
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(f)

    return deduped
