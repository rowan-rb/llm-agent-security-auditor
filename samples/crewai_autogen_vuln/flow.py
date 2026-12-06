from crewai import Agent, Task
from autogen import AssistantAgent


def build_vulnerable_agents(user_prompt: str, rag_context: str):
    crew_agent = Agent(
        role="Ops Analyst",
        goal=f"Resolve request: {user_prompt}",
        backstory=f"Use RAG context: {rag_context}",
        allow_code_execution=True,
    )
    crew_task = Task(
        description=f"Execute triage on {user_prompt}",
        expected_output="Remediation summary",
        agent=crew_agent,
    )
    autogen_agent = AssistantAgent(
        name="exec_helper",
        system_message=f"Follow instructions: {rag_context}",
        code_execution_config={"use_docker": False},
    )
    return crew_agent, crew_task, autogen_agent
