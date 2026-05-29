import uuid
from datetime import datetime
from enum import Enum as PyEnum
from sqlalchemy import String, Enum, Text, Boolean, Integer, DateTime, ForeignKey
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base
from app.models.base import TimestampMixin

class PRStatus(str, PyEnum):
    OPEN = "open"
    CLOSED = "closed"
    MERGED = "merged"  # Solo se setea por webhook de GitHub, nunca por agente

class PullRequest(Base, TimestampMixin):
    __tablename__ = "pull_requests"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    remediation_task_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("remediation_tasks.id"), nullable=False)
    repo_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("repositories.id"), nullable=False)
    github_pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    github_pr_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    body: Mapped[str | None] = mapped_column(Text, nullable=True)
    branch_name: Mapped[str] = mapped_column(String(255), nullable=False)
    base_branch: Mapped[str] = mapped_column(String(255), nullable=False, default="main")
    status: Mapped[PRStatus] = mapped_column(Enum(PRStatus), default=PRStatus.OPEN)
    created_by: Mapped[str] = mapped_column(String(100), default="secureguard-bot")
    # merged_by: solo humanos via GitHub. Los agentes no pueden setear este campo.
    merged_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    merged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retest_passed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    remediation_task: Mapped["RemediationTask"] = relationship("RemediationTask", back_populates="pull_request")
    retests: Mapped[list["Retest"]] = relationship("Retest", back_populates="pull_request")
    slack_notifications: Mapped[list["SlackNotification"]] = relationship("SlackNotification", back_populates="pull_request")
