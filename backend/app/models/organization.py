import uuid
from sqlalchemy import String, Boolean, BigInteger, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base
from app.models.base import TimestampMixin

class Organization(Base, TimestampMixin):
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), nullable=False, unique=True)
    github_org_id: Mapped[int] = mapped_column(BigInteger, nullable=False, unique=True)
    github_installation_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    allowlist_repositories: Mapped[list] = mapped_column(JSONB, default=list, nullable=False)
    settings: Mapped[dict] = mapped_column(JSONB, default=dict, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    repositories: Mapped[list["Repository"]] = relationship("Repository", back_populates="organization")

    __table_args__ = (Index("ix_organizations_github_org_id", "github_org_id"),)
