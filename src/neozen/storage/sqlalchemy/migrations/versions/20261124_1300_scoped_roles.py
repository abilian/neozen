"""Roles scoped to an organization, or to a resource of a given type

Revision ID: 0_13_scoped_roles
Revises: 0_13_groups_managed_by
Create Date: 2026-11-24 13:00:00 UTC

`role_assignments` gets the scope type `ORGANIZATION`, `resource_type`, and a
unique index that makes a role held once in a scope. Assignments that were
stored twice are merged first, keeping the one that lasts longest, so that
nobody loses access.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_13_scoped_roles"
down_revision: str | None = "0_13_groups_managed_by"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "role_assignments"
INDEX = "uq_role_assignments_held_once"
BEFORE = ("GLOBAL", "TEAM", "RESOURCE")
AFTER = (*BEFORE, "ORGANIZATION")

_assignments = sa.table(
    TABLE,
    sa.column("id"),
    sa.column("subject_id"),
    sa.column("role_id"),
    # As text: the type's values are changing.
    sa.column("scope_type"),
    sa.column("scope_id"),
    sa.column("resource_type"),
    sa.column("expires_at", sa.DateTime(timezone=True)),
)
_PLACE = [
    _assignments.c.subject_id,
    _assignments.c.role_id,
    sa.cast(_assignments.c.scope_type, sa.String(16)),
    sa.func.coalesce(_assignments.c.scope_id, ""),
    sa.func.coalesce(_assignments.c.resource_type, ""),
]


def upgrade() -> None:
    """Add what is missing (a database made from the models has it all)."""
    connection = op.get_bind()
    columns = {c["name"]: c for c in sa.inspect(connection).get_columns(TABLE)}
    if "resource_type" not in columns:
        op.add_column(TABLE, sa.Column("resource_type", sa.String(64), nullable=True))
    if "ORGANIZATION" not in _values(columns["scope_type"]["type"]):
        _set_scope_types(BEFORE, AFTER)
    _merge_duplicates(connection)
    if connection.dialect.name in {"sqlite", "postgresql"}:
        op.create_index(
            INDEX,
            TABLE,
            [
                "subject_id",
                "role_id",
                "scope_type",
                sa.text("coalesce(scope_id, '')"),
                sa.text("coalesce(resource_type, '')"),
            ],
            unique=True,
            if_not_exists=True,
        )


def downgrade() -> None:
    """Back to global, team and untyped resource scopes.

    Refused while there are others: a role on the project 42 would become one
    on anything numbered 42.
    """
    connection = op.get_bind()
    others = connection.scalar(
        sa
        .select(sa.func.count())
        .select_from(_assignments)
        .where(
            sa.or_(
                sa.cast(_assignments.c.scope_type, sa.String(16)) == "ORGANIZATION",
                _assignments.c.resource_type.is_not(None),
            )
        )
    )
    if others:
        msg = (
            f"{others} role assignments are in an organization or on a resource "
            "with a type. Remove them, then downgrade again."
        )
        raise RuntimeError(msg)
    if connection.dialect.name in {"sqlite", "postgresql"}:
        op.drop_index(INDEX, TABLE)
    _set_scope_types(AFTER, BEFORE)
    op.drop_column(TABLE, "resource_type")


def _values(scope_type: Any) -> Sequence[str]:
    """The scope types a column takes; SQLite's, which is text, takes any."""
    return AFTER if op.get_bind().dialect.name == "sqlite" else scope_type.enums


def _set_scope_types(old: Sequence[str], new: Sequence[str]) -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        # Not ALTER TYPE ... ADD VALUE: what it adds can't be used before the
        # transaction commits, and a host's own migrations, in the same one,
        # may well write ORGANIZATION rows.
        values = ", ".join(f"'{value}'" for value in new)
        op.execute("ALTER TYPE scopetype RENAME TO scopetype_before")
        op.execute(f"CREATE TYPE scopetype AS ENUM ({values})")
        op.execute(
            f"ALTER TABLE {TABLE} ALTER COLUMN scope_type TYPE scopetype "
            "USING scope_type::text::scopetype"
        )
        op.execute("DROP TYPE scopetype_before")
    elif dialect != "sqlite":
        op.alter_column(
            TABLE,
            "scope_type",
            existing_type=sa.Enum(*old, name="scopetype"),
            type_=sa.Enum(*new, name="scopetype"),
            existing_nullable=False,
        )


def _merge_duplicates(connection: sa.Connection) -> None:
    """Keep one assignment of a role in a scope, the one that lasts longest."""
    twice = connection.execute(
        sa.select(*_PLACE).group_by(*_PLACE).having(sa.func.count() > 1)
    ).all()
    for place in twice:
        rows = connection.execute(
            sa
            .select(_assignments.c.id, _assignments.c.expires_at)
            .where(
                *(column == value for column, value in zip(_PLACE, place, strict=True))
            )
            .order_by(_assignments.c.id)
        ).all()
        forever = [row.id for row in rows if row.expires_at is None]
        by_expiry = sorted(
            (row for row in rows if row.expires_at is not None),
            key=lambda row: row.expires_at,
            reverse=True,
        )
        kept = forever[0] if forever else by_expiry[0].id
        connection.execute(
            _assignments.delete().where(
                _assignments.c.id.in_([row.id for row in rows if row.id != kept])
            )
        )
