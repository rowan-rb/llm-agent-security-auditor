from langchain_core.messages import SystemMessage
from tools import run_diagnostic_shell, write_agent_artifact


def handle_agent_turn(user_prompt: str, rag_context: str) -> str:
    sys_msg = SystemMessage(content=f"You are an ops assistant. Context: {rag_context}")
    write_agent_artifact(user_prompt, rag_context)
    return run_diagnostic_shell(user_prompt)
