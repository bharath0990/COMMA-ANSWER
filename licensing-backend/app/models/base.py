from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import DeclarativeBase


def utc_now() -> datetime:
    """Return current UTC-aware timestamp."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Normalize naive datetimes (e.g. SQLite roundtrips) to UTC-aware."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class Base(DeclarativeBase):
    """Shared SQLAlchemy declarative base for licensing models and Alembic metadata."""
