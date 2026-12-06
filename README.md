
---

## Elite Capabilities Added for Production & Red-Team Rigor

- **Dynamic Adversarial Runner (`dynamic-scanner/runner.py`)**: Executes multi-vector probes (direct prompt hijacking, indirect RAG poisoning, MCP tool metadata poisoning, and path traversal) and scans outputs for credential/private-key leakage.
- **Ground-Truth Benchmarking (`rule-engine/benchmark.py`)**: Computes `precision`, `recall`, `F1`, and false-positive/false-negative rule diffs against labeled fixtures so rule changes are quantitatively verified.
- **MCP Command & Transport Hardening (`mcp-auditor/auditor.py`)**: Audits MCP server definitions for plaintext secrets in `env`, unauthenticated `http://` endpoints, wildcard permissions (`*` / `all`), and unpinned `npx -y` or shell-chained `stdio` commands.
- **Dashboard-Ready CI Gate (`ci-gate/gate.py` & `.github/workflows/agent-security-gate.yml`)**: Blocks pull requests when findings meet or exceed `--fail-on` (`low`, `medium`, `high`, `critical`) and emits structured JSON reports with severity breakdowns.

---

## License

Released under the [MIT License](LICENSE).
