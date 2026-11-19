"""Email change links

Revision ID: 0_11_email_change_tokens
Revises: 0_10_group_invitation_otp_stores
Create Date: 2026-11-19 12:00:00 UTC

`EmailChangeService` keeps its links in their own table, shaped as
`email_verification_tokens`.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_11_email_change_tokens"
down_revision: str | None = "0_10_group_invitation_otp_stores"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create the table, unless the baseline did."""
    if "email_change_tokens" in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        "email_change_tokens",
        sa.Column("token_hash", sa.String(length=128), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("subject_id", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["subject_id"], ["subjects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("token_hash"),
    )
    op.create_index(
        op.f("ix_email_change_tokens_email"), "email_change_tokens", ["email"]
    )
    op.create_index(
        op.f("ix_email_change_tokens_subject_id"),
        "email_change_tokens",
        ["subject_id"],
    )


def downgrade() -> None:
    """Drop it."""
    op.drop_table("email_change_tokens")
