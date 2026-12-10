"""Operator CLI for secure first-administrator bootstrap (Stage 2C)."""

import argparse
import asyncio
import getpass
import sys

from sqlalchemy import create_engine, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.crypto import generate_p256_keypair_pem
from app.core.security import AdminRole, hash_password, validate_password_strength
from app.database.session import build_asyncpg_connect_args, normalize_async_postgres_url
from app.models import Admin, LicenseEvent


def bootstrap_first_admin_sync(session: Session, email: str, password: str) -> Admin:
    """Create the initial super_admin if and only if zero admins exist."""
    normalized_email = email.strip().lower()
    if not normalized_email or "@" not in normalized_email:
        raise ValueError("A valid administrator email address is required.")

    violations = validate_password_strength(password, normalized_email)
    if violations:
        raise ValueError(" ".join(violations))

    existing_count = session.execute(select(func.count(Admin.id))).scalar_one()
    if existing_count > 0:
        raise RuntimeError(
            "Bootstrap denied: at least one administrator already exists."
        )

    admin = Admin(
        email=normalized_email,
        password_hash=hash_password(password),
        role=AdminRole.SUPER_ADMIN.value,
        is_active=True,
    )
    session.add(admin)
    session.flush()

    session.add(
        LicenseEvent(
            actor_type="system",
            actor_id="cli_bootstrap",
            event_type="admin_bootstrapped",
            details={"admin_id": str(admin.id), "role": admin.role},
        )
    )
    session.commit()
    session.refresh(admin)
    return admin


async def _bootstrap_async(database_url: str, email: str, password: str) -> Admin:
    normalized_url = normalize_async_postgres_url(database_url)
    kwargs = {}
    if normalized_url.startswith("postgresql+asyncpg://"):
        kwargs["connect_args"] = build_asyncpg_connect_args(database_url)
    engine = create_async_engine(normalized_url, **kwargs)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with session_factory() as db:
            normalized_email = email.strip().lower()
            if not normalized_email or "@" not in normalized_email:
                raise ValueError("A valid administrator email address is required.")
            violations = validate_password_strength(password, normalized_email)
            if violations:
                raise ValueError(" ".join(violations))

            existing_count = (await db.execute(select(func.count(Admin.id)))).scalar_one()
            if existing_count > 0:
                raise RuntimeError(
                    "Bootstrap denied: at least one administrator already exists."
                )

            admin = Admin(
                email=normalized_email,
                password_hash=hash_password(password),
                role=AdminRole.SUPER_ADMIN.value,
                is_active=True,
            )
            db.add(admin)
            await db.flush()

            db.add(
                LicenseEvent(
                    actor_type="system",
                    actor_id="cli_bootstrap",
                    event_type="admin_bootstrapped",
                    details={"admin_id": str(admin.id), "role": admin.role},
                )
            )
            await db.commit()
            await db.refresh(admin)
            return admin
    finally:
        await engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description="Comma Answer Licensing Operator CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    boot = sub.add_parser("bootstrap-admin", help="Create the initial super_admin account")
    boot.add_argument("--email", required=True, help="Initial super_admin email")
    boot.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read initial password from stdin instead of interactive prompt",
    )

    gen_keys = sub.add_parser(
        "generate-signing-keys",
        help="Generate an ES256 (ECDSA P-256) keypair for license lease signing",
    )
    gen_keys.add_argument("--kid", default="ca-lease-v1", help="Key identifier (kid)")

    args = parser.parse_args()
    if args.command == "generate-signing-keys":
        priv_pem, pub_pem = generate_p256_keypair_pem()
        print(f"# Key ID: {args.kid}")
        print("# Store ES256_PRIVATE_KEY ONLY in your backend secret manager (never in Git or client):")
        print(priv_pem.strip())
        print("\n# Distribute ES256_PUBLIC_KEY in backend config and desktop client:")
        print(pub_pem.strip())
        return 0
    if args.command == "bootstrap-admin":
        settings = get_settings()
        db_url = settings.database_url.strip()
        if not db_url or "CHANGE_ME" in db_url:
            print("DATABASE_URL must be configured before bootstrapping.", file=sys.stderr)
            return 1

        if args.password_stdin:
            password = sys.stdin.readline().rstrip("\r\n")
        else:
            password = getpass.getpass("Initial super_admin password: ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                print("Passwords do not match.", file=sys.stderr)
                return 1

        try:
            if "+asyncpg" in db_url or db_url.startswith(("postgres://", "postgresql://")):
                admin = asyncio.run(_bootstrap_async(db_url, args.email, password))
            else:
                engine = create_engine(db_url)
                try:
                    with Session(engine) as db:
                        admin = bootstrap_first_admin_sync(db, args.email, password)
                finally:
                    engine.dispose()
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1

        print(f"Bootstrapped initial super_admin id={admin.id} email={admin.email}")
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
