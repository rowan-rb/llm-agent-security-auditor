# llm-agent-security-auditor
**Static Interprocedural AST Taint Tracking, MCP Governance, SARIF 2.1.0 CI Gate & Adversarial Red-Team Suite for Autonomous LLM Agents**

`llm-agent-security-auditor` is a Principal/Staff-grade security engineering platform and CI validation harness designed to audit autonomous coding agents, multi-agent orchestrations, and Model Context Protocol (MCP) server configurations before they reach production.

Unlike naive regex linters or single-file static checks that miss multi-hop data flows, ignore framework-specific execution boundaries, or rely on uncalibrated heuristics, `llm-agent-security-auditor` combines:
1. **Fixed-point interprocedural and cross-file AST taint analysis** (`taint-core/engine.py`) tracking untrusted sources across helper functions, class methods, `self.*` instance state, variable aliases, `.format()`, container mutators (`.append()`, `.extend()`, `.update()`), and sanitizer boundaries.
2. **Framework-aware security rules for LangChain, CrewAI, and AutoGen** (`taint-core/framework_rules.py` & `taint-core/sandbox_rules.py`) covering LCEL pipe chains (`|`), `.invoke()` / `.ainvoke()` / `.stream()` / `.batch()`, CrewAI `Agent`/`Task` fields and autonomy flags (`allow_code_execution`, `allow_delegation`), AutoGen sandbox and human-in-the-loop settings (`use_docker`, `human_input_mode`), tool docstring/metadata poisoning, `subprocess` with `shell=True`, unsafe `yaml.load()` (`CWE-502`), predictable temporary files (`CWE-377`), and `os.environ` leakage (`CWE-200`).
3. **MCP configuration and supply-chain governance auditing** (`mcp-auditor/auditor.py`) for JSON and YAML server manifests (`mcpServers` / `servers`), flagging plaintext secrets in `env`, disabled TLS certificate verification, unauthenticated `http://` transports, SSRF/cloud metadata/wildcard host targets (`169.254.169.254`, `metadata.google.internal`, `0.0.0.0`), wildcard tool permissions (`*` / `all`), and unpinned `npx -y` or shell-chained `stdio` commands.
4. **Adversarial red-team probing and runtime leakage detection** (`red-team/corpus.json`, `red-team/simulator.py`, and `dynamic-scanner/runner.py`) using a versioned multi-vector probe corpus and regex/pattern scanners for leaked tokens, cloud keys, and private key material.
5. **OWASP Agentic Top 10 (2026) + CWE rule registry, ground-truth benchmarking (`precision`, `recall`, `F1`), and CI/CD merge gates** (`rule-engine/`, `ci-gate/`, and `run_audit.py`) emitting **SARIF 2.1.0**, **JSON**, **Markdown**, and **HTML** audit reports.

## Table of Contents
- Design Philosophy & Core Problems Solved
- End-to-End System Architecture
- Rule Catalog — OWASP Agentic Top 10 (2026) & CWE Mapping
- Deep Dive: Static Taint Engine, Framework Rules & Sandbox Checks
- Deep Dive: MCP Configuration & Supply-Chain Governance
- Deep Dive: Dynamic Red-Team Scanner, Ground-Truth Benchmarking & CI Gate
- Execution Lifecycle & Scan Pipeline
- Repository Structure
- Installation & Environment Setup
- Running Tests, Benchmarks & Multi-Format Audits
- CLI Options, Exit Codes & CI/CD Integration
- Creating Custom Rules, Fixtures & Red-Team Probes
- Interpreting Real Audit Results & Failure Modes
- Architectural Trade-Offs & Operational Notes
- License

## Design Philosophy & Core Problems Solved

Securing autonomous agents in realistic software engineering and tool-execution workflows fails when security tooling treats prompts, retrieved documents, and MCP tool schemas like conventional deterministic inputs:

| Common Agent Security Failure Mode | Impact on Production & CI Integrity | How `llm-agent-security-auditor` Addresses It |
| :--- | :--- | :--- |
| Cross-File & Stateful Taint Blindness | Untrusted prompts, RAG chunks, or tool responses flow across modules, helper functions, `self.*` attributes, or list/dict mutations into shell execution, file writes, or outbound network sinks undetected. | Builds project-wide AST symbol maps across module functions and class methods, running iterative fixed-point propagation with full `call_chain` attribution and sanitizer pruning. |
| Excessive Agency in Multi-Agent Frameworks | Frameworks configured with `allow_code_execution=True`, `allow_delegation=True`, `human_input_mode="NEVER"`, or `use_docker=False` escalate prompt injection into arbitrary host execution or unauthorized lateral delegation. | Dedicated framework rules inspect LangChain/LCEL, CrewAI, and AutoGen constructors and runtime flags against `AGT-TAINT-001`, `AGT-PROMPT-004`, and `MCP-SEC-003`. |
| Insecure MCP Servers & Supply Chain | Hardcoded credentials in MCP `env`, plaintext `http://` endpoints without auth, disabled TLS checks, cloud metadata/SSRF URLs, wildcard permissions (`*`), or unpinned `npx -y` / shell-chained `stdio` commands expose infrastructure. | Parses JSON and YAML MCP server manifests and enforces credential, transport, host, permission, and execution-boundary checks prior to deployment. |
| Hidden Tool & Metadata Poisoning | Malicious instructions embedded inside tool docstrings or MCP descriptions hijack model planning or exfiltrate environment state. | Scans tool docstrings for instruction-override/exfiltration markers (`POISON_MARKERS`) and pairs static checks with dynamic adversarial probing (`--dynamic`). |
| Uncalibrated Rule Quality & Non-Standard Reports | Ad-hoc rules produce high false-positive noise or fail to integrate with enterprise security dashboards and pull-request checks. | Benchmarks rules against labeled ground-truth fixtures (`precision`, `recall`, `F1`), enforces `--fail-on` exit gates, and exports **SARIF 2.1.0**, **JSON**, **Markdown**, and **HTML**. |

## End-to-End System Architecture

The auditor is organized into decoupled modules so each analysis layer—static AST taint propagation, framework/sandbox policy rules, MCP manifest governance, dynamic red-team probing, ground-truth benchmarking, and SARIF/CI reporting—can be tested, calibrated, and extended independently:

```text
+---------------------------------------------------------------------------------------------------+
|                                   run_audit.py (CLI Entry Point)                                  |
|  Loads Target & Configs | Runs Static, MCP & Dynamic Scans | Enforces --fail-on Gate            |
+-------------------------------------------------+-------------------------------------------------+
                                                  |
                                                  v
+---------------------------------------------------------------------------------------------------+
|                           taint-core/ & mcp-auditor/ (Static Analysis)                            |
|                                                                                                   |
|  +-----------------------------+    +--------------------------------+    +--------------------+  |
|  |   AST & Fixed-Point Taint   |    |   Framework & Sandbox Rules    |    |  MCP Config & Stdio|  |
|  | - Cross-file function/method|    | - LangChain LCEL & .invoke()   |    |  Auditor           |  |
|  |   summaries                 |    | - CrewAI & AutoGen guards      |    | - Secrets in env   |  |
|  | - self.* & mutator tracking |    | - shell=True, CWE-502, CWE-377 |    | - http:// & TLS    |  |
|  | - Sanitizer pruning & dedup |    | - Docstring poisoning & env    |    | - Wildcards & npx  |  |
|  +--------------+--------------+    +---------------+----------------+    +---------+----------+  |
|                 |                                   |                               |             |
+-----------------+-----------------------------------+-------------------------------+-------------+
                  \                                   |                               /
                   v                                  v                              v
+-------------------------------------------------+   +---------------------------------------------+
|            rule-engine/                         |   |            red-team/ & dynamic-scanner/     |
| - RULE_REGISTRY (OWASP 2026 + CWE)              |   | - Versioned adversarial probe corpus.json   |
| - Finding Pydantic schema & severity ranks      |   | - Guard defense-rate evaluation             |
| - benchmark.py & benchmark_cli.py (P / R / F1)  |   | - Runtime secret leakage regex scanner      |
+------------------------+------------------------+   +----------------------+----------------------+
                         \                                                 /
                          +------------------------+------------------------+
                                                   |
                                                   v
+---------------------------------------------------------------------------------------------------+
|                          ci-gate/ (Enforcement & Multi-Format Reporting)                          |
|  - evaluate_gate() with --fail-on (low|medium|high|critical) and severity breakdown               |
|  - sarif.py (SARIF 2.1.0), html_report.py (standalone HTML), JSON & Markdown report writers      |
+---------------------------------------------------------------------------------------------------+
