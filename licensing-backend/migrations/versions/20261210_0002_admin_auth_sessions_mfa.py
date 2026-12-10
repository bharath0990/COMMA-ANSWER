"""Add administrator roles, MFA, lockout tracking, sessions, and recovery codes.

Revision ID: 20261210_0002
Revises: 20261210_0001
Create Date: 2026-12-10 17:35:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20261210_0002"
down_revision: Union[str, Sequence[str], None] = "20261210_0001"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

NEW_TABLES = ("admin_sessions", "admin_mfa_recovery_codes")


def upgrade() -> None:
    with op.batch_alter_table("admins") as batch_op:
        batch_op.add_column(
            sa.Column("role", sa.String(length=24), server_default="support_admin", nullable=False)
        )
        batch_op.add_column(
            sa.Column("mfa_enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False)
        )
        batch_op.add_column(sa.Column("mfa_secret_enc", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("mfa_pending_secret_enc", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("mfa_enrolled_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(
            sa.Column("failed_login_attempts", sa.Integer(), server_default="0", nullable=False)
        )
        batch_op.add_column(
            sa.Column("last_failed_login_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(
            sa.Column(
                "password_changed_at",
                sa.DateTime(timezone=True),
                server_default=sa.func.now(),
                nullable=False,
            )
        )
        batch_op.add_column(sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True))
        batch_op.add_column(sa.Column("disabled_by", sa.Uuid(as_uuid=True), nullable=True))
        batch_op.create_check_constraint(
            "ck_admins_role", "role IN ('super_admin', 'support_admin')"
        )
        batch_op.create_check_constraint(
            "ck_admins_failed_login_attempts", "failed_login_attempts >= 0"
        )
        batch_op.create_foreign_key(
            "fk_admins_disabled_by", "admins", ["disabled_by"], ["id"], ondelete="SET NULL"
        )

    op.create_index("ix_admins_role", "admins", ["role"], unique=False)

    op.create_table(
        "admin_sessions",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("admin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("session_token_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_token_hash", sa.String(length=64), nullable=False),
        sa.Column("mfa_verified", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("mfa_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ip_hash", sa.String(length=64), server_default="", nullable=False),
        sa.Column("user_agent", sa.String(length=256), server_default="", nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.String(length=128), server_default="", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["admin_id"], ["admins.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("session_token_hash", name="uq_admin_sessions_token_hash"),
    )
    op.create_index("ix_admin_sessions_admin_id", "admin_sessions", ["admin_id"], unique=False)
    op.create_index("ix_admin_sessions_expires_at", "admin_sessions", ["expires_at"], unique=False)

    op.create_table(
        "admin_mfa_recovery_codes",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("admin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("code_hash", sa.Text(), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["admin_id"], ["admins.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_admin_mfa_recovery_codes_admin_id",
        "admin_mfa_recovery_codes",
        ["admin_id"],
        unique=False,
    )

    if op.get_context().dialect.name == "postgresql":
        for table_name in NEW_TABLES:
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
    op.drop_index("ix_admin_mfa_recovery_codes_admin_id", table_name="admin_mfa_recovery_codes")
    op.drop_table("admin_mfa_recovery_codes")

    op.drop_index("ix_admin_sessions_expires_at", table_name="admin_sessions")
    op.drop_index("ix_admin_sessions_admin_id", table_name="admin_sessions")
    op.drop_table("admin_sessions")

    op.drop_index("ix_admins_role", table_name="admins")
    with op.batch_alter_table("admins") as batch_op:
        batch_op.drop_constraint("fk_admins_disabled_by", type_="foreignkey")
        batch_op.drop_constraint("ck_admins_failed_login_attempts", type_="check")
        batch_op.drop_constraint("ck_admins_role", type_="check")
        batch_op.drop_column("disabled_by")
        batch_op.drop_column("disabled_at")
        batch_op.drop_column("password_changed_at")
        batch_op.drop_column("locked_until")
        batch_op.drop_column("last_failed_login_at")
        batch_op.drop_column("failed_login_attempts")
        batch_op.drop_column("mfa_enrolled_at")
        batch_op.drop_column("mfa_pending_secret_enc")
        batch_op.drop_column("mfa_secret_enc")
        batch_op.drop_column("mfa_enabled")
        batch_op.drop_column("role")
