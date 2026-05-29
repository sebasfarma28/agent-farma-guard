import uuid
from enum import Enum as PyEnum
from sqlalchemy import String, Enum, DateTime, Text, ForeignKey, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from datetime import datetime
from app.database import Base
from app.models.base import TimestampMixin

class ScanStatus(str, PyEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

class ScanType(str, PyEnum):
    FULL = "full"
    SAST_ONLY = "sast_only"
    SECRETS_ONLY = "secrets_only"
    DEPS_ONLY = "deps_only"
    DAST_ONLY = "dast_only"
    SCHEDULED = "scheduled"

class Scan(Base, TimestampMixin):
    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    repo_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("repositories.id"), nullable=False)
    triggered_by: Mapped[str] = mapped_column(String(255), nullable=False)
    scan_type: Mapped[ScanType] = mapped_column(Enum(ScanType), nullable=False, default=ScanType.FULL)
    status: Mapped[ScanStatus] = mapped_column(Enum(ScanStatus), nullable=False, default=ScanStatus.PENDING)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    worker_task_ids: Mapped[list] = mapped_column(JSONB, default=list)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    findings_count: Mapped[dict] = mapped_column(JSONB, default=dict)

    repository: Mapped["Repository"] = relationship("Repository", back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship("Finding", back_populates="scan")

    __table_args__ = (Index("ix_scans_repo_id_status", "repo_id", "status"),)
