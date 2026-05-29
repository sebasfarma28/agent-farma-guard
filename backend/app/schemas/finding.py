from pydantic import BaseModel, Field, field_validator
from typing import Optional
from datetime import datetime
from uuid import UUID
from app.models.finding import FindingSeverity, FindingCategory, FindingStatus
from app.core.security import sanitize_text_for_output

class FindingResponse(BaseModel):
    id: UUID
    scan_id: UUID
    repo_id: UUID
    title: str
    description: Optional[str] = None
    severity: FindingSeverity
    category: FindingCategory
    status: FindingStatus
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    code_snippet: Optional[str] = None  # Ya sanitizado en el modelo
    rule_id: Optional[str] = None
    cwe: Optional[str] = None
    cvss_score: Optional[float] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}

    @field_validator("code_snippet", mode="before")
    @classmethod
    def sanitize_snippet(cls, v):
        if v:
            return sanitize_text_for_output(v[:500])
        return v

class FindingUpdate(BaseModel):
    status: Optional[FindingStatus] = None
    false_positive_reason: Optional[str] = Field(None, max_length=1000)
