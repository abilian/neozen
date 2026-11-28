"""Personal API tokens

Revision ID: 0_14_api_tokens
Revises: 0_14_group_roles
Create Date: 2026-11-28 18:00:00 UTC

`api_tokens`: a person's tokens, for programs that call an API in their name.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_14_api_tokens"
down_revision: str | None = "0_14_group_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "api_tokens"


def upgrade() -> None:
    """Create the table, unless it is there already."""
    if sa.inspect(op.get_bind()).has_table(TABLE):
        return
    op.create_table(
        TABLE,
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column(
            "subject_id",
            sa.String(64),
            sa.ForeignKey("subjects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("hint", sa.String(64), nullable=False),
        sa.Column("scopes", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.UniqueConstraint("token_hash"),
        sa.Index("ix_api_tokens_subject_id", "subject_id"),
    )


def downgrade() -> None:
    """Drop it, and the tokens with it."""
    op.drop_table(TABLE)
