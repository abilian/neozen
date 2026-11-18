"""Keep exchanged authorization codes

Revision ID: 0_10_oauth_code_used_at
Revises: 0_10_oauth_timezones
Create Date: 2026-11-18 12:00:00 UTC

An exchanged code was deleted, so its replay looked like an unknown code.
`oauth_authorization_codes.used_at` marks it used instead: a replay is
recognized and the tokens issued from it are revoked (RFC 6749 §4.1.2).
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_10_oauth_code_used_at"
down_revision: str | None = "0_10_oauth_timezones"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the column if it is missing (the baseline creates it)."""
    table = "oauth_authorization_codes"
    columns = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}
    if "used_at" not in columns:
        with op.batch_alter_table(table) as batch:
            batch.add_column(
                sa.Column("used_at", sa.DateTime(timezone=True), nullable=True)
            )


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table("oauth_authorization_codes") as batch:
        batch.drop_column("used_at")
