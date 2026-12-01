"""Sessions know the password they were opened with; reset links their address

Revision ID: 0_15_password_stamps
Revises: 0_14_api_tokens
Create Date: 2026-12-01 12:00:00 UTC

`sessions.password_stamp` is a digest of the password hash a sign-in checked:
a session opened with a password changed since then lets nobody in, though it
was created after the change ended the others. `password_reset_tokens.email`
is the address a link was sent to: one sent to an address changed since then
resets nothing. Both are empty in the rows already there, which they don't
concern.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_15_password_stamps"
down_revision: str | None = "0_14_api_tokens"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

COLUMNS = {
    "sessions": sa.Column("password_stamp", sa.String(64), nullable=True),
    "password_reset_tokens": sa.Column("email", sa.String(320), nullable=True),
}


def upgrade() -> None:
    """Add the columns, unless the models made them."""
    inspector = sa.inspect(op.get_bind())
    for table, column in COLUMNS.items():
        if column.name not in {c["name"] for c in inspector.get_columns(table)}:
            with op.batch_alter_table(table) as batch:
                batch.add_column(column.copy())


def downgrade() -> None:
    """Drop the columns."""
    for table, column in COLUMNS.items():
        with op.batch_alter_table(table) as batch:
            batch.drop_column(column.name)
