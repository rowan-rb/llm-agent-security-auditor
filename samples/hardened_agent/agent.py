import shlex
import subprocess
from pathlib import Path


def sanitize_arg(raw: str) -> str:
    return shlex.quote(raw)


def safe_write(base_dir: Path, filename: str, content: str) -> None:
    target = (base_dir / Path(filename).name).resolve()
    target.write_text(content, encoding="utf-8")


def handle_safe_turn(user_prompt: str) -> str:
    cleaned = sanitize_arg(user_prompt)
    return subprocess.check_output(["echo", cleaned], shell=False, text=True)
