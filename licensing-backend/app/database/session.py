from typing import Any, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from app.models.license import License


def normalize_async_postgres_url(raw_url: str) -> str:
    """Normalize postgres:// or postgresql:// URLs to postgresql+asyncpg://."""
    cleaned = raw_url.strip()
    if cleaned.startswith("postgres://"):
        cleaned = "postgresql+asyncpg://" + cleaned[len("postgres://") :]
    elif cleaned.startswith("postgresql://") and "+asyncpg" not in cleaned:
        cleaned = "postgresql+asyncpg://" + cleaned[len("postgresql://") :]

    # asyncpg rejects psycopg2's `sslmode` query param; translate cleanly to `connect_args`.
    if cleaned.startswith("postgresql+asyncpg://") and "?" in cleaned:
        parsed = urlparse(cleaned)
        filtered = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k.lower() != "sslmode"]
        cleaned = urlunparse(parsed._replace(query=urlencode(filtered)))
    return cleaned


def build_asyncpg_connect_args(raw_url: str) -> dict[str, Any]:
    """Build asyncpg connect_args disabling prepared statement cache and enabling TLS for Supabase."""
    args: dict[str, Any] = {"statement_cache_size": 0}
    parsed = urlparse(raw_url.strip())
    host = (parsed.hostname or "").lower()
    query = {k.lower(): v.lower() for k, v in parse_qsl(parsed.query)}
    ssl_mode = query.get("sslmode") or query.get("ssl")
    if ssl_mode in {"require", "verify-ca", "verify-full", "true"} or host.endswith(
        (".supabase.co", ".supabase.com")
    ):
        args["ssl"] = "require"
    return args


def build_async_engine(database_url: str) -> Optional[AsyncEngine]:
    """Create an async SQLAlchemy engine lazily without opening connections.

    Returns None when DATABASE_URL is empty or still set to a placeholder.
    """
    cleaned = database_url.strip()
    if not cleaned or "CHANGE_ME" in cleaned or "[YOUR-DATABASE-PASSWORD]" in cleaned:
        return None

    normalized = normalize_async_postgres_url(cleaned)
    kwargs: dict = {"pool_pre_ping": True}
    if normalized.startswith("postgresql+asyncpg://"):
        # Disable asyncpg statement cache for Supabase PgBouncer transaction poolers.
        kwargs["connect_args"] = build_asyncpg_connect_args(cleaned)
    return create_async_engine(normalized, **kwargs)


def build_session_factory(engine: Optional[AsyncEngine]) -> Optional[async_sessionmaker[AsyncSession]]:
    """Build an async session factory when an engine is configured."""
    if engine is None:
        return None
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


def build_locked_license_query(key_id: str, dialect_name: str) -> Select[tuple[License]]:
    """Build a license lookup query using SELECT ... FOR UPDATE on row-locking dialects.

    Combines PostgreSQL row-level locking with the partial unique index
    uq_active_device_per_license to prevent concurrent activation races.
    """
    stmt = select(License).where(License.key_id == key_id)
    if dialect_name != "sqlite":
        stmt = stmt.with_for_update()
    return stmt


def lock_license_row_sync(session: Session, key_id: str) -> Optional[License]:
    """Execute transactional license row lookup with row-level lock when supported."""
    dialect_name = session.bind.dialect.name if session.bind is not None else "postgresql"
    stmt = build_locked_license_query(key_id, dialect_name)
    return session.execute(stmt).scalar_one_or_none()
