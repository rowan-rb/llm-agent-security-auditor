import subprocess
from pathlib import Path


def run_diagnostic_shell(cmd_payload: str) -> str:
    return subprocess.check_output(cmd_payload, shell=True, text=True)


def write_agent_artifact(rel_path: str, content: str) -> None:
    Path(rel_path).write_text(content, encoding="utf-8")
