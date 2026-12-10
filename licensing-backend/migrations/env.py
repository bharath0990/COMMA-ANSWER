import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

import app.models  # noqa: F401  # Register all ORM models on Base.metadata
from app.core.config import get_settings
from app.database.session import build_asyncpg_connect_args, normalize_async_postgres_url
from app.models.base import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _resolve_url() -> str:
    configured = (config.get_main_option("sqlalchemy.url") or "").strip()
    if configured:
        if configured.startswith(("postgres://", "postgresql://")):
            return normalize_async_postgres_url(configured)
        return configured

    settings = get_settings()
    if settings.database_url.strip():
        return normalize_async_postgres_url(settings.database_url)
    return ""


def _is_async_url(url: str) -> bool:
    return "+asyncpg" in url or "+aiosqlite" in url


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode without opening a database connection."""
    url = _resolve_url() or "postgresql+asyncpg://postgres:placeholder@localhost:5432/postgres"
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations(url: str, raw_url: str) -> None:
    """Run migrations in 'online' mode using an async SQLAlchemy engine."""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = url

    connect_args = build_asyncpg_connect_args(raw_url) if url.startswith("postgresql+asyncpg://") else {}
    connectable = async_engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
        connect_args=connect_args,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_sync_migrations(url: str) -> None:
    """Run migrations in 'online' mode using a synchronous engine (e.g. local SQLite tests)."""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = url

    connectable = engine_from_config(
        section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        do_run_migrations(connection)

    connectable.dispose()


def run_migrations_online() -> None:
    raw_url = (config.get_main_option("sqlalchemy.url") or "").strip() or get_settings().database_url.strip()
    url = _resolve_url()
    if not url:
        raise RuntimeError("No DATABASE_URL or sqlalchemy.url configured for online migrations.")
    if _is_async_url(url):
        asyncio.run(run_async_migrations(url, raw_url))
    else:
        run_sync_migrations(url)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
