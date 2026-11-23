"""Keep when the subject signed in on an authorization code

Revision ID: 0_12_oauth_code_auth_time
Revises: 0_11_oauth_token_indexes
Create Date: 2026-11-23 12:00:00 UTC

`oauth_authorization_codes.auth_time`: when the subject signed in, which
the ID token issued for the code carries (OIDC Core §2), and which
`prompt=login` and `max_age` are checked against.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_12_oauth_code_auth_time"
down_revision: str | None = "0_11_oauth_token_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the column if it is missing (the baseline creates it)."""
    table = "oauth_authorization_codes"
    columns = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}
    if "auth_time" not in columns:
        with op.batch_alter_table(table) as batch:
            batch.add_column(
                sa.Column("auth_time", sa.DateTime(timezone=True), nullable=True)
            )


def downgrade() -> None:
    """Drop the column."""
    with op.batch_alter_table("oauth_authorization_codes") as batch:
        batch.drop_column("auth_time")
