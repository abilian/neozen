"""Groups kept by a directory

Revision ID: 0_13_groups_managed_by
Revises: 0_12_oauth_code_auth_time
Create Date: 2026-11-24 12:00:00 UTC

`groups.managed_by`: the directory, or the application's rule, that keeps
the group, null for administrators; `groups.external_id`: the directory's
own id for it. Both unique per keeper. A unique index doesn't compare
NULLs, so the groups of administrators, which may share a name, aren't
concerned.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_13_groups_managed_by"
down_revision: str | None = "0_12_oauth_code_auth_time"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

COLUMNS = {"managed_by": 64, "external_id": 255}
INDEXES = {
    "uq_groups_managed_by_name": ["managed_by", "name"],
    "uq_groups_managed_by_external_id": ["managed_by", "external_id"],
}


def upgrade() -> None:
    """Add each column and index, unless it is there already.

    Not in a batch: on SQLite it would make the table again and drop the
    old one, and its memberships with it where foreign keys are checked.
    """
    inspector = sa.inspect(op.get_bind())
    columns = {c["name"] for c in inspector.get_columns("groups")}
    indexes = {i["name"] for i in inspector.get_indexes("groups")}
    for name, length in COLUMNS.items():
        if name not in columns:
            op.add_column("groups", sa.Column(name, sa.String(length), nullable=True))
    for name, on in INDEXES.items():
        if name not in indexes:
            op.create_index(name, "groups", on, unique=True)


def downgrade() -> None:
    """Drop them: the groups of a directory become administrators'."""
    for name in INDEXES:
        op.drop_index(name, "groups")
    for name in COLUMNS:
        op.drop_column("groups", name)
