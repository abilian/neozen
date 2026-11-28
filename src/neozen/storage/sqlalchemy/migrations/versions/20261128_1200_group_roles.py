"""Roles of groups, with a scope and an expiry

Revision ID: 0_14_group_roles
Revises: 0_13_downgrade_check
Create Date: 2026-11-28 12:00:00 UTC

`group_role_assignments` gets the scope and the expiry that `role_assignments`
has, and its unique index. Until now a group's roles gave nothing: from now on
they do, so those already there are expired, for an administrator to renew,
and nobody gains a permission by the upgrade.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "0_14_group_roles"
down_revision: str | None = "0_13_downgrade_check"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "group_role_assignments"
INDEX = "uq_group_role_assignments_held_once"
SCOPE_INDEX = "ix_group_role_assignments_scope_id"
SCOPE_TYPES = ("GLOBAL", "TEAM", "RESOURCE", "ORGANIZATION")

# PostgreSQL's type is role_assignments': not made again, nor dropped.
_SCOPE_TYPE = sa.Enum(*SCOPE_TYPES, name="scopetype").with_variant(
    postgresql.ENUM(*SCOPE_TYPES, name="scopetype", create_type=False), "postgresql"
)

_assignments = sa.table(
    TABLE,
    sa.column("id"),
    sa.column("group_id"),
    sa.column("role_id"),
    sa.column("granted_at", sa.DateTime(timezone=True)),
    sa.column("scope_type"),
    sa.column("expires_at", sa.DateTime(timezone=True)),
)


def upgrade() -> None:
    """Add the columns, unless the models made them, then the index."""
    connection = op.get_bind()
    columns = {c["name"] for c in sa.inspect(connection).get_columns(TABLE)}
    if "expires_at" not in columns:
        op.add_column(
            TABLE,
            sa.Column(
                "scope_type", _SCOPE_TYPE, nullable=False, server_default="GLOBAL"
            ),
        )
        op.add_column(TABLE, sa.Column("scope_id", sa.String(64), nullable=True))
        op.add_column(TABLE, sa.Column("resource_type", sa.String(64), nullable=True))
        op.add_column(
            TABLE, sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True)
        )
        op.create_index(SCOPE_INDEX, TABLE, ["scope_id"])
        connection.execute(_assignments.update().values(expires_at=datetime.now(UTC)))
        _merge_duplicates(connection)
    if connection.dialect.name in {"sqlite", "postgresql"}:
        op.create_index(
            INDEX,
            TABLE,
            [
                "group_id",
                "role_id",
                "scope_type",
                sa.text("coalesce(scope_id, '')"),
                sa.text("coalesce(resource_type, '')"),
            ],
            unique=True,
            if_not_exists=True,
        )


def downgrade() -> None:
    """Back to global roles of groups, which give nothing.

    Refused while a group holds a role in a scope: it would become global.
    """
    connection = op.get_bind()
    scoped = connection.scalar(
        sa
        .select(sa.func.count())
        .select_from(_assignments)
        .where(sa.cast(_assignments.c.scope_type, sa.String(16)) != "GLOBAL")
    )
    if scoped:
        msg = (
            f"{scoped} group role assignments are in a scope. Remove them, then "
            "downgrade again."
        )
        raise RuntimeError(msg)
    if connection.dialect.name in {"sqlite", "postgresql"}:
        op.drop_index(INDEX, TABLE)
    op.drop_index(SCOPE_INDEX, TABLE)
    for column in ("expires_at", "resource_type", "scope_id", "scope_type"):
        op.drop_column(TABLE, column)


def _merge_duplicates(connection: sa.Connection) -> None:
    """Keep the first of a role given twice to a group: all are global now."""
    place = [_assignments.c.group_id, _assignments.c.role_id]
    twice = connection.execute(
        sa.select(*place).group_by(*place).having(sa.func.count() > 1)
    ).all()
    for given in twice:
        ids = connection.scalars(
            sa
            .select(_assignments.c.id)
            .where(
                _assignments.c.group_id == given.group_id,
                _assignments.c.role_id == given.role_id,
            )
            .order_by(_assignments.c.granted_at, _assignments.c.id)
        ).all()
        connection.execute(_assignments.delete().where(_assignments.c.id.in_(ids[1:])))
