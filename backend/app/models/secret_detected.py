import uuid
from datetime import datetime
from sqlalchemy import String, Integer, Boolean, DateTime, ForeignKey, event
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base

class SecretDetected(Base):
    __tablename__ = "secrets_detected"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("findings.id"), nullable=False)
    secret_type: Mapped[str] = mapped_column(String(100), nullable=False)
    # SIEMPRE enmascarado — nunca el valor real
    masked_value: Mapped[str] = mapped_column(String(100), nullable=False)
    file_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(String(40), nullable=True)
    detector_name: Mapped[str | None] = mapped_column(String(50), nullable=True)
    is_rotated: Mapped[bool] = mapped_column(Boolean, default=False)
    rotation_recommended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="secret")

# Validar que masked_value nunca sea el secreto completo (longitud y patron)
@event.listens_for(SecretDetected, "before_insert")
@event.listens_for(SecretDetected, "before_update")
def validate_masked_value(mapper, connection, target):
    from app.core.security import mask_secret
    v = target.masked_value or ""
    if len(v) > 20 and "****" not in v:
        target.masked_value = mask_secret(v)
