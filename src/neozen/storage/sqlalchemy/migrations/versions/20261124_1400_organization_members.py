"""Who belongs to an organization

Revision ID: 0_13_organization_members
Revises: 0_13_scoped_roles
Create Date: 2026-11-24 14:00:00 UTC
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_13_organization_members"
down_revision: str | None = "0_13_scoped_roles"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "organization_memberships"


def upgrade() -> None:
    """Create the table, unless it is there already."""
    if sa.inspect(op.get_bind()).has_table(TABLE):
        return
    op.create_table(
        TABLE,
        sa.Column(
            "organization_id",
            sa.String(64),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "subject_id",
            sa.String(64),
            sa.ForeignKey("subjects.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("joined_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "added_by",
            sa.String(64),
            sa.ForeignKey("subjects.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Index("ix_organization_memberships_subject_id", "subject_id"),
    )


def downgrade() -> None:
    """Drop it."""
    op.drop_table(TABLE)
