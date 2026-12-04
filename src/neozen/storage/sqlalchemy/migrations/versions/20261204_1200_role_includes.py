"""Roles that include roles

Revision ID: 0_16_role_includes
Revises: 0_15_removals
Create Date: 2026-12-04 12:00:00 UTC

A role may include others: `committer` holds what `collaborator` holds.
`roles.includes` names the roles a role includes, `roles.included` all of
them, transitively, and `roles.own_permissions` the role's own permissions
once it includes some; `roles.permissions` keeps everything the role grants.
In the rows already there, a role includes nothing: the first two are empty,
the third NULL, which says that `permissions` are all the role's own.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_16_role_includes"
down_revision: str | None = "0_15_removals"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _columns() -> list[sa.Column[str]]:
    """New each time: a `Column` joins one table only, once."""
    return [
        sa.Column("includes", sa.String(1024), nullable=False, server_default=""),
        sa.Column("included", sa.String(1024), nullable=False, server_default=""),
        sa.Column("own_permissions", sa.Text(), nullable=True),
    ]


def upgrade() -> None:
    """Add the columns, unless the models made them."""
    inspector = sa.inspect(op.get_bind())
    present = {c["name"] for c in inspector.get_columns("roles")}
    missing = [c for c in _columns() if c.name not in present]
    if missing:
        with op.batch_alter_table("roles") as batch:
            for column in missing:
                batch.add_column(column)


def downgrade() -> None:
    """Drop the columns. A role that included others keeps their
    permissions, as its own.

    In place: on SQLite a batch makes the table again, and dropping the old
    one deletes the assignments that refer to it where foreign keys are
    checked.
    """
    for column in _columns():
        op.drop_column("roles", column.name)
