SHELL := pwsh
.SHELLFLAGS := -NoProfile -Command
PYTHON := .\.venv\Scripts\python.exe
PYTEST := .\.venv\Scripts\pytest.exe

.PHONY: test audit-vuln audit-safe clean

test:
	$(PYTEST) -v .\tests\test_auditor.py

audit-vuln:
	$(PYTHON) .\run_audit.py --target .\samples\vulnerable_agent --out .\outputs\vuln_report.json --md-out .\outputs\vuln_report.md --fail-on high

audit-safe:
	$(PYTHON) .\run_audit.py --target .\samples\hardened_agent --out .\outputs\safe_report.json --md-out .\outputs\safe_report.md --fail-on high

clean:
	Get-ChildItem -Path . -Include __pycache__,.pytest_cache -Recurse -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
