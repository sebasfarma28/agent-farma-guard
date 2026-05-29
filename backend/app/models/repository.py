import uuid
from sqlalchemy import String, Boolean, BigInteger, DateTime, Index, ForeignKey
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from datetime import datetime
from app.database import Base
from app.models.base import TimestampMixin

class Repository(Base, TimestampMixin):
    __tablename__ = "repositories"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("organizations.id"), nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    github_repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    default_branch: Mapped[str] = mapped_column(String(255), default="main")
    languages: Mapped[list] = mapped_column(JSONB, default=list)
    clone_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    ssh_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    scan_schedule: Mapped[str | None] = mapped_column(String(100), nullable=True)
    is_allowed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    settings: Mapped[dict] = mapped_column(JSONB, default=dict)

    organization: Mapped["Organization"] = relationship("Organization", back_populates="repositories")
    scans: Mapped[list["Scan"]] = relationship("Scan", back_populates="repository")

    __table_args__ = (Index("ix_repositories_full_name", "full_name"),)
