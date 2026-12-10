import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text, Uuid, func, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, utc_now

if TYPE_CHECKING:
    from app.models.device import Device
    from app.models.user import User


class License(Base):
    """Issued application license bound to a user; stores keyed HMAC-SHA-256, never plaintext."""

    __tablename__ = "licenses"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'revoked', 'expired', 'suspended')",
            name="ck_licenses_status",
        ),
        CheckConstraint("max_active_devices = 1", name="ck_licenses_single_device_policy"),
        CheckConstraint(
            "offline_grace_hours >= 0 AND offline_grace_hours <= 720",
            name="ck_licenses_offline_grace_hours",
        ),
        CheckConstraint("revocation_epoch >= 1", name="ck_licenses_revocation_epoch"),
        CheckConstraint(
            "max_device_resets IS NULL OR max_device_resets >= 0",
            name="ck_licenses_max_device_resets",
        ),
        CheckConstraint("reset_count >= 0", name="ck_licenses_reset_count"),
        Index("ix_licenses_user_id", "user_id"),
        Index("ix_licenses_status", "status"),
        Index("ix_licenses_expires_at", "expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )
    key_id: Mapped[str] = mapped_column(String(16), unique=True, nullable=False)
    key_hmac: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="active", server_default="active"
    )
    max_active_devices: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    offline_grace_hours: Mapped[int] = mapped_column(
        Integer, nullable=False, default=48, server_default="48"
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("admins.id", ondelete="SET NULL"),
        nullable=True,
    )
    revoked_reason: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")
    revocation_epoch: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default="1"
    )
    max_device_resets: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    reset_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    device_reset_required: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("admins.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=utc_now,
        onupdate=utc_now,
        server_default=func.now(),
    )

    user: Mapped["User"] = relationship(back_populates="licenses")
    devices: Mapped[list["Device"]] = relationship(
        back_populates="license",
        cascade="all, delete-orphan",
    )
