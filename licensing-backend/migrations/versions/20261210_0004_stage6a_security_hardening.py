"""Add Stage 6A step-up TOTP replay protection and key rollover manifest storage."""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "20261210_0004"
down_revision: Union[str, None] = "20261210_0003"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "admins",
        sa.Column("last_reset_totp_step", sa.BigInteger(), nullable=True),
    )
    op.add_column(
        "signing_keys",
        sa.Column("rollover_manifest_token", sa.Text(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("signing_keys", "rollover_manifest_token")
    op.drop_column("admins", "last_reset_totp_step")
