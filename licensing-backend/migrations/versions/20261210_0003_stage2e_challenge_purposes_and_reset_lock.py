"""Expand challenge purposes for refresh/deactivate and add admin-only reset lock.

Revision ID: 20261210_0003
Revises: 20261210_0002
Create Date: 2026-12-10 17:48:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "20261210_0003"
down_revision: Union[str, Sequence[str], None] = "20261210_0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("auth_challenges") as batch_op:
        batch_op.drop_constraint("ck_auth_challenges_purpose", type_="check")
        batch_op.create_check_constraint(
            "ck_auth_challenges_purpose",
            "purpose IN ('activate', 'verify', 'refresh', 'deactivate')",
        )

    with op.batch_alter_table("licenses") as batch_op:
        batch_op.add_column(
            sa.Column(
                "device_reset_required",
                sa.Boolean(),
                server_default=sa.text("false"),
                nullable=False,
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("licenses") as batch_op:
        batch_op.drop_column("device_reset_required")

    with op.batch_alter_table("auth_challenges") as batch_op:
        batch_op.drop_constraint("ck_auth_challenges_purpose", type_="check")
        batch_op.create_check_constraint(
            "ck_auth_challenges_purpose",
            "purpose IN ('activate', 'verify')",
        )
