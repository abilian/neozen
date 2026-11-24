"""OAuth client options: PKCE exemption and back-channel logout

Revision ID: 0_10_oauth_client_options
Revises: 0_9_1_rate_limit_locks
Create Date: 2026-10-29 13:00:00 UTC

Adds two columns to ``oauth_clients``: ``require_pkce`` (a confidential
client can be exempt from PKCE) and ``backchannel_logout_uri`` (where
the provider posts OIDC back-channel logout tokens). On a fresh database
the baseline already creates them, and this revision changes nothing.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_10_oauth_client_options"
down_revision: str | None = "0_9_1_rate_limit_locks"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Add the client option columns if they are missing.

    Not in a batch: with this default, SQLite would make the table again and
    drop the old one, which the tables that refer to it forbid.
    """
    columns = {
        column["name"]
        for column in sa.inspect(op.get_bind()).get_columns("oauth_clients")
    }
    if "require_pkce" not in columns:
        op.add_column(
            "oauth_clients",
            sa.Column(
                "require_pkce",
                sa.Boolean(),
                server_default=sa.true(),
                nullable=False,
            ),
        )
    if "backchannel_logout_uri" not in columns:
        op.add_column(
            "oauth_clients",
            sa.Column("backchannel_logout_uri", sa.Text(), nullable=True),
        )


def downgrade() -> None:
    """Drop the client option columns."""
    with op.batch_alter_table("oauth_clients") as batch:
        batch.drop_column("backchannel_logout_uri")
        batch.drop_column("require_pkce")
