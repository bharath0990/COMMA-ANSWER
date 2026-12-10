import uuid
from typing import Any, Optional

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.license_event import LicenseEvent


def add_audit_event(
    db: AsyncSession,
    *,
    actor_type: str,
    actor_id: str,
    event_type: str,
    ip_hash: str = "",
    user_agent: str = "",
    license_id: Optional[uuid.UUID] = None,
    device_id: Optional[uuid.UUID] = None,
    details: Optional[dict[str, Any]] = None,
) -> LicenseEvent:
    """Append an audit event to the current database transaction without exposing secrets."""
    evt = LicenseEvent(
        license_id=license_id,
        device_id=device_id,
        actor_type=actor_type,
        actor_id=actor_id[:128],
        event_type=event_type[:48],
        ip_hash=ip_hash[:64],
        user_agent=user_agent[:256],
        details=details or {},
    )
    db.add(evt)
    return evt
