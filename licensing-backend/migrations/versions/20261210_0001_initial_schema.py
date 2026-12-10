"""Initial licensing schema, constraints, indexes, and Supabase RLS policies.

Revision ID: 20261210_0001
Revises:
Create Date: 2026-12-10 17:30:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "20261210_0001"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ALL_TABLES = (
    "admins",
    "users",
    "licenses",
    "devices",
    "auth_challenges",
    "license_events",
    "signing_keys",
)


def upgrade() -> None:
    # 1. admins
    op.create_table(
        "admins",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email", name="uq_admins_email"),
    )
    op.create_index("ix_admins_is_active", "admins", ["is_active"], unique=False)

    # 2. users
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("full_name", sa.String(length=200), server_default="", nullable=False),
        sa.Column("status", sa.String(length=24), server_default="active", nullable=False),
        sa.Column("notes", sa.Text(), server_default="", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("status IN ('active', 'suspended', 'deleted')", name="ck_users_status"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("email", name="uq_users_email"),
    )
    op.create_index("ix_users_status", "users", ["status"], unique=False)

    # 3. licenses
    op.create_table(
        "licenses",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("key_id", sa.String(length=16), nullable=False),
        sa.Column("key_hmac", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="active", nullable=False),
        sa.Column("max_active_devices", sa.Integer(), server_default="1", nullable=False),
        sa.Column("offline_grace_hours", sa.Integer(), server_default="48", nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("revoked_reason", sa.Text(), server_default="", nullable=False),
        sa.Column("revocation_epoch", sa.Integer(), server_default="1", nullable=False),
        sa.Column("max_device_resets", sa.Integer(), nullable=True),
        sa.Column("reset_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("created_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "status IN ('active', 'revoked', 'expired', 'suspended')",
            name="ck_licenses_status",
        ),
        sa.CheckConstraint("max_active_devices = 1", name="ck_licenses_single_device_policy"),
        sa.CheckConstraint(
            "offline_grace_hours >= 0 AND offline_grace_hours <= 720",
            name="ck_licenses_offline_grace_hours",
        ),
        sa.CheckConstraint("revocation_epoch >= 1", name="ck_licenses_revocation_epoch"),
        sa.CheckConstraint(
            "max_device_resets IS NULL OR max_device_resets >= 0",
            name="ck_licenses_max_device_resets",
        ),
        sa.CheckConstraint("reset_count >= 0", name="ck_licenses_reset_count"),
        sa.ForeignKeyConstraint(["created_by"], ["admins.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["revoked_by"], ["admins.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("key_hmac", name="uq_licenses_key_hmac"),
        sa.UniqueConstraint("key_id", name="uq_licenses_key_id"),
    )
    op.create_index("ix_licenses_expires_at", "licenses", ["expires_at"], unique=False)
    op.create_index("ix_licenses_status", "licenses", ["status"], unique=False)
    op.create_index("ix_licenses_user_id", "licenses", ["user_id"], unique=False)

    # 4. devices
    op.create_table(
        "devices",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("license_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("public_key_spki", sa.Text(), nullable=False),
        sa.Column("key_thumbprint", sa.String(length=64), nullable=False),
        sa.Column("key_storage_kind", sa.String(length=24), nullable=False),
        sa.Column("device_fingerprint_hash", sa.String(length=64), nullable=False),
        sa.Column("machine_label", sa.String(length=128), server_default="", nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("registered_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("deactivated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deactivated_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("deactivation_reason", sa.Text(), server_default="", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "key_storage_kind IN ('tpm_ksp', 'dpapi_cng')",
            name="ck_devices_key_storage_kind",
        ),
        sa.CheckConstraint(
            "(is_active = TRUE) OR (deactivated_at IS NOT NULL)",
            name="ck_devices_deactivated_timestamp",
        ),
        sa.ForeignKeyConstraint(["deactivated_by"], ["admins.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["license_id"], ["licenses.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_devices_key_thumbprint", "devices", ["key_thumbprint"], unique=False)
    op.create_index("ix_devices_license_id", "devices", ["license_id"], unique=False)
    op.create_index(
        "uq_active_device_per_license",
        "devices",
        ["license_id"],
        unique=True,
        postgresql_where=sa.text("is_active = true"),
        sqlite_where=sa.text("is_active = 1"),
    )

    # 5. auth_challenges
    op.create_table(
        "auth_challenges",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("purpose", sa.String(length=24), nullable=False),
        sa.Column("key_id", sa.String(length=16), nullable=True),
        sa.Column("license_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("purpose IN ('activate', 'verify')", name="ck_auth_challenges_purpose"),
        sa.ForeignKeyConstraint(["license_id"], ["licenses.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("nonce", name="uq_auth_challenges_nonce"),
    )
    op.create_index("ix_auth_challenges_expires_at", "auth_challenges", ["expires_at"], unique=False)
    op.create_index("ix_auth_challenges_license_id", "auth_challenges", ["license_id"], unique=False)

    # 6. license_events
    op.create_table(
        "license_events",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("license_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("device_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("actor_type", sa.String(length=24), nullable=False),
        sa.Column("actor_id", sa.String(length=128), server_default="", nullable=False),
        sa.Column("event_type", sa.String(length=48), nullable=False),
        sa.Column("ip_hash", sa.String(length=64), server_default="", nullable=False),
        sa.Column("user_agent", sa.String(length=256), server_default="", nullable=False),
        sa.Column(
            "details",
            sa.JSON().with_variant(postgresql.JSONB(), "postgresql"),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "actor_type IN ('admin', 'client', 'system')",
            name="ck_license_events_actor_type",
        ),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["license_id"], ["licenses.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_license_events_created_at", "license_events", ["created_at"], unique=False)
    op.create_index("ix_license_events_device_id", "license_events", ["device_id"], unique=False)
    op.create_index("ix_license_events_event_type", "license_events", ["event_type"], unique=False)
    op.create_index("ix_license_events_license_id", "license_events", ["license_id"], unique=False)

    # 7. signing_keys
    op.create_table(
        "signing_keys",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("kid", sa.String(length=64), nullable=False),
        sa.Column("algorithm", sa.String(length=16), server_default="ES256", nullable=False),
        sa.Column("public_key_pem", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), server_default="active", nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("algorithm IN ('ES256')", name="ck_signing_keys_algorithm"),
        sa.CheckConstraint(
            "status IN ('active', 'verify_only', 'retired')",
            name="ck_signing_keys_status",
        ),
        sa.ForeignKeyConstraint(["created_by"], ["admins.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("kid", name="uq_signing_keys_kid"),
    )
    op.create_index("ix_signing_keys_status", "signing_keys", ["status"], unique=False)
    op.create_index(
        "uq_signing_keys_single_active",
        "signing_keys",
        ["status"],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
        sqlite_where=sa.text("status = 'active'"),
    )

    # Supabase / PostgreSQL Row-Level Security & privilege hardening
    if op.get_context().dialect.name == "postgresql":
        for table_name in ALL_TABLES:
            op.execute(f"ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY")
            op.execute(f"REVOKE ALL ON TABLE {table_name} FROM PUBLIC")
            op.execute(
                f"""
                DO $$
                BEGIN
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
                        REVOKE ALL ON TABLE {table_name} FROM anon;
                    END IF;
                    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
                        REVOKE ALL ON TABLE {table_name} FROM authenticated;
                    END IF;
                END
                $$
                """
            )


def downgrade() -> None:
    op.drop_index("uq_signing_keys_single_active", table_name="signing_keys")
    op.drop_index("ix_signing_keys_status", table_name="signing_keys")
    op.drop_table("signing_keys")

    op.drop_index("ix_license_events_license_id", table_name="license_events")
    op.drop_index("ix_license_events_event_type", table_name="license_events")
    op.drop_index("ix_license_events_device_id", table_name="license_events")
    op.drop_index("ix_license_events_created_at", table_name="license_events")
    op.drop_table("license_events")

    op.drop_index("ix_auth_challenges_license_id", table_name="auth_challenges")
    op.drop_index("ix_auth_challenges_expires_at", table_name="auth_challenges")
    op.drop_table("auth_challenges")

    op.drop_index("uq_active_device_per_license", table_name="devices")
    op.drop_index("ix_devices_license_id", table_name="devices")
    op.drop_index("ix_devices_key_thumbprint", table_name="devices")
    op.drop_table("devices")

    op.drop_index("ix_licenses_user_id", table_name="licenses")
    op.drop_index("ix_licenses_status", table_name="licenses")
    op.drop_index("ix_licenses_expires_at", table_name="licenses")
    op.drop_table("licenses")

    op.drop_index("ix_users_status", table_name="users")
    op.drop_table("users")

    op.drop_index("ix_admins_is_active", table_name="admins")
    op.drop_table("admins")
