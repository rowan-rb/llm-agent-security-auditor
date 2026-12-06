from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RuleMetadata(BaseModel):
    rule_id: str
    title: str
    default_severity: Severity
    category: str
    owasp_agentic_2026: str
    cwe_id: str
    description: str
    remediation: str


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    category: str
    owasp_agentic_2026: str
    cwe_id: str
    file_path: str
    line_number: int = 1
    source: Optional[str] = None
    sink: Optional[str] = None
    call_chain: list[str] = Field(default_factory=list)
    summary: str
    remediation: str
    ground_truth: Optional[bool] = None
