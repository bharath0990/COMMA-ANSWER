import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database.session import build_locked_license_query
from app.models import (
    Admin,
    AuthChallenge,
    Device,
    License,
    LicenseEvent,
    SigningKey,
    User,
)

EXPECTED_TABLES = {
    "admins",
    "users",
    "licenses",
    "devices",
    "auth_challenges",
    "license_events",
    "signing_keys",
}


def _make_alembic_config(db_url: str) -> Config:
    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    return cfg


def _sqlite_engine_with_fk(db_path: Path):
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")

    @event.listens_for(engine, "connect")
    def _enable_sqlite_fk(dbapi_connection, _connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


def test_alembic_upgrade_inspect_and_downgrade_roundtrip(tmp_path: Path):
    db_path = tmp_path / "stage2b_mig.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    cfg = _make_alembic_config(db_url)

    # Upgrade to head
    command.upgrade(cfg, "head")

    engine = _sqlite_engine_with_fk(db_path)
    try:
        inspector = inspect(engine)
        tables = set(inspector.get_table_names())
        assert EXPECTED_TABLES.issubset(tables)
        assert "alembic_version" in tables

        device_indexes = {idx["name"]: idx for idx in inspector.get_indexes("devices")}
        assert "uq_active_device_per_license" in device_indexes
        assert device_indexes["uq_active_device_per_license"]["unique"] in (1, True)

        # Rollback to base
        command.downgrade(cfg, "base")
        inspector_after = inspect(engine)
        remaining = set(inspector_after.get_table_names())
        assert EXPECTED_TABLES.isdisjoint(remaining)

        # Re-upgrade cleanly
        command.upgrade(cfg, "head")
        assert EXPECTED_TABLES.issubset(set(inspect(engine).get_table_names()))
    finally:
        engine.dispose()


def test_alembic_offline_postgresql_sql_includes_rls_and_partial_index(capsys):
    cfg = _make_alembic_config(
        "postgresql+asyncpg://postgres:placeholder@localhost:5432/comma_answer",
    )
    command.upgrade(cfg, "head", sql=True)
    sql = capsys.readouterr().out

    for table in EXPECTED_TABLES:
        assert f"CREATE TABLE {table}" in sql
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;" in sql
        assert f"REVOKE ALL ON TABLE {table} FROM PUBLIC;" in sql

    assert "CREATE UNIQUE INDEX uq_active_device_per_license ON devices (license_id) WHERE is_active = true" in sql
    assert "CREATE UNIQUE INDEX uq_signing_keys_single_active ON signing_keys (status) WHERE status = 'active'" in sql


def test_foreign_keys_duplicate_keys_and_one_active_device_constraint(tmp_path: Path):
    db_path = tmp_path / "stage2b_constraints.db"
    cfg = _make_alembic_config(f"sqlite:///{db_path.as_posix()}")
    command.upgrade(cfg, "head")

    engine = _sqlite_engine_with_fk(db_path)
    try:
        with Session(engine) as db:
            admin = Admin(email="admin@example.com", password_hash="$argon2id$v=19$m=65536,t=3,p=4$salt$hash")
            user = User(email="alice@example.com", full_name="Alice")
            db.add_all([admin, user])
            db.commit()

            # A user may hold multiple licenses
            lic1 = License(
                user_id=user.id,
                key_id="KEYID001",
                key_hmac="a" * 64,
                created_by=admin.id,
            )
            lic2 = License(
                user_id=user.id,
                key_id="KEYID002",
                key_hmac="b" * 64,
                created_by=admin.id,
            )
            db.add_all([lic1, lic2])
            db.commit()

            # Invalid user reference blocked by FK
            with pytest.raises(IntegrityError):
                db.add(
                    License(
                        user_id=uuid.uuid4(),
                        key_id="BADUSER1",
                        key_hmac="c" * 64,
                    )
                )
                db.commit()
            db.rollback()

            # Duplicate key_id blocked by unique constraint
            with pytest.raises(IntegrityError):
                db.add(
                    License(
                        user_id=user.id,
                        key_id="KEYID001",
                        key_hmac="d" * 64,
                    )
                )
                db.commit()
            db.rollback()

            # Duplicate key_hmac blocked by unique constraint
            with pytest.raises(IntegrityError):
                db.add(
                    License(
                        user_id=user.id,
                        key_id="KEYID003",
                        key_hmac="a" * 64,
                    )
                )
                db.commit()
            db.rollback()

            # Invalid license reference on device blocked by FK
            with pytest.raises(IntegrityError):
                db.add(
                    Device(
                        license_id=uuid.uuid4(),
                        public_key_spki="spki-invalid",
                        key_thumbprint="e" * 64,
                        key_storage_kind="tpm_ksp",
                        device_fingerprint_hash="f" * 64,
                    )
                )
                db.commit()
            db.rollback()

            # Bind first active device to lic1
            dev1 = Device(
                license_id=lic1.id,
                public_key_spki="spki-1",
                key_thumbprint="1" * 64,
                key_storage_kind="tpm_ksp",
                device_fingerprint_hash="2" * 64,
                machine_label="LAPTOP-1",
                is_active=True,
            )
            db.add(dev1)
            db.commit()

            # Second active device on same license blocked by partial unique index
            with pytest.raises(IntegrityError):
                db.add(
                    Device(
                        license_id=lic1.id,
                        public_key_spki="spki-2",
                        key_thumbprint="3" * 64,
                        key_storage_kind="dpapi_cng",
                        device_fingerprint_hash="4" * 64,
                        machine_label="DESKTOP-2",
                        is_active=True,
                    )
                )
                db.commit()
            db.rollback()

            # Admin-only device reset deactivates dev1 -> replacement dev2 can be bound
            dev1.is_active = False
            dev1.deactivated_at = datetime.now(timezone.utc)
            dev1.deactivated_by = admin.id
            dev1.deactivation_reason = "Hardware replacement"
            db.commit()

            dev2 = Device(
                license_id=lic1.id,
                public_key_spki="spki-2",
                key_thumbprint="3" * 64,
                key_storage_kind="dpapi_cng",
                device_fingerprint_hash="4" * 64,
                machine_label="DESKTOP-2",
                is_active=True,
            )
            db.add(dev2)
            db.commit()

            # Deleting user with existing licenses blocked by ON DELETE RESTRICT
            with pytest.raises(IntegrityError):
                db.delete(user)
                db.commit()
            db.rollback()

            # Audit event + challenge + signing key persistence
            evt = LicenseEvent(
                license_id=lic1.id,
                device_id=dev2.id,
                actor_type="admin",
                actor_id=str(admin.id),
                event_type="device_reset",
                details={"reason": "Hardware replacement"},
            )
            challenge = AuthChallenge(
                nonce="nonce-unique-1",
                purpose="activate",
                key_id=lic1.key_id,
                license_id=lic1.id,
                expires_at=datetime.now(timezone.utc) + timedelta(seconds=120),
            )
            skey = SigningKey(
                kid="ca-lease-v1",
                public_key_pem="-----BEGIN PUBLIC KEY-----\nplaceholder\n-----END PUBLIC KEY-----",
                status="active",
                created_by=admin.id,
            )
            db.add_all([evt, challenge, skey])
            db.commit()
    finally:
        engine.dispose()


def test_postgresql_row_locking_query_uses_for_update():
    stmt = build_locked_license_query("KEYID001", "postgresql")
    compiled = str(stmt.compile(dialect=postgresql.dialect()))
    assert "FOR UPDATE" in compiled
