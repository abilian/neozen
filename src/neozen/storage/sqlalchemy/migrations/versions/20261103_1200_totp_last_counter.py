"""Record the last accepted TOTP code

Revision ID: 0_10_totp_last_counter
Revises: 0_10_lowercase_emails
Create Date: 2026-11-03 12:00:00 UTC

A TOTP code is good once: `subjects.totp_last_counter` keeps the time step
of the last one accepted.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_10_totp_last_counter"
down_revision: str | None = "0_10_lowercase_emails"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the column if it is missing."""
    columns = {
        column["name"] for column in sa.inspect(op.get_bind()).get_columns("subjects")
    }
    if "totp_last_counter" not in columns:
        with op.batch_alter_table("subjects") as batch:
            batch.add_column(
                sa.Column("totp_last_counter", sa.Integer(), nullable=True)
            )


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table("subjects") as batch:
        batch.drop_column("totp_last_counter")
