
---

## Elite Capabilities Added for Production & Red-Team Rigor

- **Dynamic Adversarial Runner (`dynamic-scanner/runner.py`)**: Executes multi-vector probes (direct prompt hijacking, indirect RAG poisoning, MCP tool metadata poisoning, and path traversal) and scans outputs for credential/private-key leakage.
- **Ground-Truth Benchmarking (`rule-engine/benchmark.py`)**: Computes `precision`, `recall`, `F1`, and false-positive/false-negative rule diffs against labeled fixtures so rule changes are quantitatively verified.
- **MCP Command & Transport Hardening (`mcp-auditor/auditor.py`)**: Audits MCP server definitions for plaintext secrets in `env`, unauthenticated `http://` endpoints, wildcard permissions (`*` / `all`), and unpinned `npx -y` or shell-chained `stdio` commands.
- **Dashboard-Ready CI Gate (`ci-gate/gate.py` & `.github/workflows/agent-security-gate.yml`)**: Blocks pull requests when findings meet or exceed `--fail-on` (`low`, `medium`, `high`, `critical`) and emits structured JSON reports with severity breakdowns.

---

## License

Released under the [MIT License](LICENSE).

---

## Architectural Trade-Offs & Known Boundaries

- **Static AST vs. Dynamic Dispatch:** `taint-core` performs fixed-point interprocedural and cross-file AST propagation with sanitizer pruning, which keeps scans fast and deterministic in CI without executing untrusted agent code. Highly dynamic dispatch (`getattr`, runtime `importlib`, or reflection-heavy wrappers) falls outside static AST resolution and is intentionally paired with the dynamic red-team runner (`--dynamic`) and runtime output leakage checks.
- **Heuristic Source/Sanitizer Naming:** Custom internal sanitizers or non-standard untrusted source wrappers should be registered in `SOURCE_TOKENS` and `SANITIZER_TOKENS` in `taint-core/engine.py` to keep false-positive and false-negative rates low on domain-specific codebases.
- **Heuristic vs. Live-Model Red-Teaming:** The default dynamic runner validates guard hooks deterministically in CI; for live LLM endpoints, pass a custom `agent_handler` callable to `run_dynamic_redteam_audit` so real model completions are evaluated against the versioned probe corpus.
