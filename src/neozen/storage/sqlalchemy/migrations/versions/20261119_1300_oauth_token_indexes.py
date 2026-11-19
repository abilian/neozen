"""Index the OAuth tokens by client and subject

Revision ID: 0_11_oauth_token_indexes
Revises: 0_11_email_change_tokens
Create Date: 2026-11-19 13:00:00 UTC

Revoking a subject's tokens for a client, and deleting a client, scanned
both token tables.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_11_oauth_token_indexes"
down_revision: str | None = "0_11_email_change_tokens"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLES = ("oauth_access_tokens", "oauth_refresh_tokens")


def upgrade() -> None:
    """Create the indexes, unless the baseline did."""
    inspector = sa.inspect(op.get_bind())
    for table in TABLES:
        name = f"ix_{table}_client_subject"
        if name not in {index["name"] for index in inspector.get_indexes(table)}:
            op.create_index(name, table, ["client_id", "subject_id"])


def downgrade() -> None:
    """Drop them."""
    for table in TABLES:
        op.drop_index(f"ix_{table}_client_subject", table_name=table)
