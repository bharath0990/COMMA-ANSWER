import uuid
from datetime import datetime
from typing import TYPE_CHECKING, Optional

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, utc_now

if TYPE_CHECKING:
    from app.models.license import License


class Device(Base):
    """Registered client device bound via ECDSA P-256 public key.

    Partial unique index uq_active_device_per_license guarantees at most one
    active device per license at the database level.
    """

    __tablename__ = "devices"
    __table_args__ = (
        CheckConstraint(
            "key_storage_kind IN ('tpm_ksp', 'dpapi_cng')",
            name="ck_devices_key_storage_kind",
        ),
        CheckConstraint(
            "(is_active = TRUE) OR (deactivated_at IS NOT NULL)",
            name="ck_devices_deactivated_timestamp",
        ),
        Index(
            "uq_active_device_per_license",
            "license_id",
            unique=True,
            postgresql_where=text("is_active = true"),
            sqlite_where=text("is_active = 1"),
        ),
        Index("ix_devices_license_id", "license_id"),
        Index("ix_devices_key_thumbprint", "key_thumbprint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    license_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("licenses.id", ondelete="CASCADE"),
        nullable=False,
    )
    public_key_spki: Mapped[str] = mapped_column(Text, nullable=False)
    key_thumbprint: Mapped[str] = mapped_column(String(64), nullable=False)
    key_storage_kind: Mapped[str] = mapped_column(String(24), nullable=False)
    device_fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    machine_label: Mapped[str] = mapped_column(
        String(128), nullable=False, default="", server_default=""
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    registered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
    last_verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, server_default=func.now()
    )
    deactivated_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    deactivated_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("admins.id", ondelete="SET NULL"),
        nullable=True,
    )
    deactivation_reason: Mapped[str] = mapped_column(
        Text, nullable=False, default="", server_default=""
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

    license: Mapped["License"] = relationship(back_populates="devices")
