"""What 0.14 deprecated goes, and a group's name is unique in its place

Revision ID: 0_15_removals
Revises: 0_15_password_stamps
Create Date: 2026-12-03 12:00:00 UTC

The team scope goes from `scopetype`, and with it from `role_assignments` and
`group_role_assignments`, which PostgreSQL rewrites and locks meanwhile. The
columns of a group's owners and admins (`group_memberships.role`), of nested
groups (`groups.parent_id`), of the groups an invitation adds to
(`invitations.group_ids_json`) and of `organizations.plan` are dropped. A
group's name is unique among its keeper's groups in an organization, or in
none (`uq_groups_name`, in place of `uq_groups_managed_by_name`).

It stops, before changing anything, where going on would change who may do
what or break the index: roles in a team scope, which only their owner can
convert, and groups that share a name, for an administrator to rename. It
says on standard error what it dropped that someone may miss: owners and
admins, who are plain members after it, and what pending invitations, nested
groups and plans held.

It is one-way: its downgrade is refused. Restore the backup made before.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_15_removals"
down_revision: str | None = "0_15_password_stamps"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

ASSIGNMENTS = ("role_assignments", "group_role_assignments")
# Where a scope is stored: the assignments, as the enum's names; the grants of
# pending invitations, as its values, which 0.15 would fail to read.
SCOPED = (*ASSIGNMENTS, "invitation_grants")
BEFORE = ("GLOBAL", "TEAM", "RESOURCE", "ORGANIZATION")
AFTER = ("GLOBAL", "RESOURCE", "ORGANIZATION")
DROPPED = {
    "group_memberships": "role",
    "groups": "parent_id",
    "invitations": "group_ids_json",
    "organizations": "plan",
}
OLD_INDEX = "uq_groups_managed_by_name"
INDEX = "uq_groups_name"

_groups = sa.table(
    "groups",
    sa.column("id"),
    sa.column("name"),
    sa.column("organization_id"),
    sa.column("managed_by"),
    sa.column("parent_id"),
)
_memberships = sa.table("group_memberships", sa.column("group_id"), sa.column("role"))
_invitations = sa.table(
    "invitations", sa.column("id"), sa.column("status"), sa.column("group_ids_json")
)
_organizations = sa.table("organizations", sa.column("id"), sa.column("plan"))
_PLACE = [
    _groups.c.name,
    sa.func.coalesce(_groups.c.organization_id, ""),
    sa.func.coalesce(_groups.c.managed_by, ""),
]


def upgrade() -> None:
    """Check, then drop what goes (a database made from the models has none)."""
    connection = op.get_bind()
    inspector = sa.inspect(connection)
    present = {
        table: {c["name"] for c in inspector.get_columns(table)} for table in DROPPED
    }
    sqlite = connection.dialect.name == "sqlite"
    _refuse_teams(connection)
    _refuse_shared_names(connection)
    if sqlite and "parent_id" in present["groups"]:
        _refuse_other_groups(inspector)
    told = _what_goes(connection, present)
    # Elsewhere the column takes its index with it; MariaDB refuses to drop
    # that index while the foreign key stands.
    for index in inspector.get_indexes("groups"):
        name = index["name"]
        if name and (
            name == OLD_INDEX or (sqlite and "parent_id" in index["column_names"])
        ):
            op.drop_index(name, "groups")
    # In place: on SQLite a batch makes the table again and drops the old one,
    # and with it the rows that refer to it, where foreign keys are checked.
    for table, column in DROPPED.items():
        if column in present[table] and table != "groups":
            op.drop_column(table, column)
    if "parent_id" in present["groups"]:
        _drop_parent_id(connection)
    if "TEAM" in _values(inspector):
        _set_scope_types(AFTER)
    if connection.dialect.name in {"sqlite", "postgresql"}:
        op.create_index(
            INDEX,
            "groups",
            [
                "name",
                sa.text("coalesce(organization_id, '')"),
                sa.text("coalesce(managed_by, '')"),
            ],
            unique=True,
            if_not_exists=True,
        )
    for line in told:
        print(f"{revision}: {line}", file=sys.stderr)


def downgrade() -> None:
    """Refused: what was dropped can't be put back."""
    msg = (
        f"{revision} is one-way: what it dropped can't be put back. Restore "
        "the backup made before upgrading."
    )
    raise RuntimeError(msg)


def _drop_parent_id(connection: sa.Connection) -> None:
    """With its foreign key. SQLite drops neither in place: `groups` is made
    again, and the rows that refer to it are put aside, then back."""
    inspector = sa.inspect(connection)  # anew: columns were dropped
    if connection.dialect.name != "sqlite":
        for key in inspector.get_foreign_keys("groups"):
            if key["constrained_columns"] == ["parent_id"] and key["name"]:
                op.drop_constraint(key["name"], "groups", type_="foreignkey")
        op.drop_column("groups", "parent_id")
        return
    referring = [
        sa.table(name, *(sa.column(c["name"]) for c in inspector.get_columns(name)))
        for name in inspector.get_table_names()
        if name != "groups"
        and any(
            key["referred_table"] == "groups"
            for key in inspector.get_foreign_keys(name)
        )
    ]
    # As stored: the columns have no types, so nothing is converted. In
    # memory, which suits SQLite's sizes.
    kept = [(table, connection.execute(sa.select(table)).all()) for table in referring]
    with op.batch_alter_table("groups", copy_from=_groups_before()) as batch:
        batch.drop_column("parent_id")
    for table, rows in kept:
        connection.execute(table.delete())
        if rows:
            connection.execute(table.insert(), [row._asdict() for row in rows])


def _refuse_other_groups(inspector: sa.Inspector) -> None:
    """SQLite makes `groups` again from 0.14's definition: a column the host
    added, or one missing, would be lost or fail the copy."""
    live = {c["name"] for c in inspector.get_columns("groups")}
    if differ := sorted(live ^ {c.name for c in _groups_before().columns}):
        msg = (
            "groups differs from NeoZen 0.14's, which SQLite makes it again "
            f"from: {', '.join(differ)}. Put it back as 0.14 left it, then "
            "upgrade again."
        )
        raise RuntimeError(msg)


def _groups_before() -> sa.Table:
    """`groups` as 0.14 left it, to make again on SQLite without `parent_id`.

    Not reflected: SQLite's reflection loses the ON DELETE of a foreign key
    written in its column, as `created_by`'s was added.
    """
    metadata = sa.MetaData()
    for referred in ("subjects", "organizations"):
        sa.Table(referred, metadata, sa.Column("id", sa.String(64), primary_key=True))
    return sa.Table(
        "groups",
        metadata,
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column(
            "parent_id",
            sa.String(64),
            sa.ForeignKey("groups.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "organization_id",
            sa.String(64),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column(
            "created_by",
            sa.String(64),
            sa.ForeignKey(
                "subjects.id",
                ondelete="SET NULL",
                name="fk_groups_created_by_subjects",
            ),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("managed_by", sa.String(64), nullable=True),
        sa.Column("external_id", sa.String(255), nullable=True),
        sa.Index("ix_groups_name", "name"),
        sa.Index("ix_groups_organization_id", "organization_id"),
        sa.Index(
            "uq_groups_managed_by_external_id", "managed_by", "external_id", unique=True
        ),
    )


def _refuse_teams(connection: sa.Connection) -> None:
    counts = {
        table: connection.scalar(
            sa
            .select(sa.func.count())
            .select_from(sa.table(table, sa.column("scope_type")))
            .where(
                sa.func.lower(sa.cast(sa.column("scope_type"), sa.String(16))) == "team"
            )
        )
        for table in SCOPED
    }
    if any(counts.values()):
        found = ", ".join(f"{table}: {count}" for table, count in counts.items())
        msg = (
            f"Roles in a team scope ({found}), which NeoZen 0.15 removes. "
            "Convert them to organization or resource scopes, then upgrade "
            "again."
        )
        raise RuntimeError(msg)


def _refuse_shared_names(connection: sa.Connection) -> None:
    shared = connection.execute(
        sa.select(*_PLACE).group_by(*_PLACE).having(sa.func.count() > 1)
    ).all()
    if shared:
        named = "; ".join(
            f"{row[0]!r}"
            + (f" in organization {row[1]}" if row[1] else "")
            + (f" kept by {row[2]}" if row[2] else "")
            for row in shared
        )
        msg = f"Groups that share a name: {named}. Rename them, then upgrade again."
        raise RuntimeError(msg)


def _what_goes(connection: sa.Connection, present: dict[str, set[str]]) -> list[str]:
    """What the columns that go hold that someone may miss."""
    told = []
    if "role" in present["group_memberships"]:
        in_charge = connection.execute(
            sa
            .select(_memberships.c.group_id, sa.func.count())
            .where(_memberships.c.role.in_(["owner", "admin"]))
            .group_by(_memberships.c.group_id)
            .order_by(_memberships.c.group_id)
        ).all()
        if in_charge:
            told.append(
                f"{sum(count for _, count in in_charge)} owners and admins of "
                "groups are plain members now; give group:manage on the group "
                "to those who should choose its members. Groups: "
                + ", ".join(group_id for group_id, _ in in_charge)
            )
    if "group_ids_json" in present["invitations"]:
        pending = connection.execute(
            sa
            .select(_invitations.c.id, _invitations.c.group_ids_json)
            .where(_invitations.c.status == "pending")
            .order_by(_invitations.c.id)
        ).all()
        groups = sorted({
            group_id
            for _, group_ids in pending
            for group_id in json.loads(group_ids or "[]")
        })
        if groups:
            told.append(
                "pending invitations no longer add to groups: " + ", ".join(groups)
            )
    if "parent_id" in present["groups"]:
        nested = connection.scalars(
            sa
            .select(_groups.c.id)
            .where(_groups.c.parent_id.is_not(None))
            .order_by(_groups.c.id)
        ).all()
        if nested:
            told.append("groups no longer nested in another: " + ", ".join(nested))
    if "plan" in present["organizations"]:
        planned = connection.execute(
            sa
            .select(_organizations.c.id, _organizations.c.plan)
            .where(_organizations.c.plan != "free")
            .order_by(_organizations.c.id)
        ).all()
        if planned:
            told.append(
                "organizations' plans dropped: "
                + ", ".join(f"{org} ({plan})" for org, plan in planned)
            )
    return told


def _values(inspector: sa.Inspector) -> Sequence[str]:
    """The scope types the column takes; SQLite's, which is text, takes any."""
    if op.get_bind().dialect.name == "sqlite":
        return AFTER
    kind = next(
        c["type"]
        for c in inspector.get_columns(ASSIGNMENTS[0])
        if c["name"] == "scope_type"
    )
    if not isinstance(kind, sa.Enum):
        msg = f"{ASSIGNMENTS[0]}.scope_type is {kind}, not the scopetype enum"
        raise TypeError(msg)
    return kind.enums


def _set_scope_types(new: Sequence[str]) -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        # A type without a value can't be altered: it is made anew, and the
        # columns, with their defaults, moved onto it.
        values = ", ".join(f"'{value}'" for value in new)
        op.execute("ALTER TYPE scopetype RENAME TO scopetype_before")
        op.execute(f"CREATE TYPE scopetype AS ENUM ({values})")
        for table in ASSIGNMENTS:
            op.execute(f"ALTER TABLE {table} ALTER COLUMN scope_type DROP DEFAULT")
            op.execute(
                f"ALTER TABLE {table} ALTER COLUMN scope_type TYPE scopetype "
                "USING scope_type::text::scopetype"
            )
        op.execute(
            "ALTER TABLE group_role_assignments ALTER COLUMN scope_type "
            "SET DEFAULT 'GLOBAL'"
        )
        op.execute("DROP TYPE scopetype_before")
    else:
        for table in ASSIGNMENTS:
            op.alter_column(
                table,
                "scope_type",
                existing_type=sa.Enum(*BEFORE, name="scopetype"),
                type_=sa.Enum(*new, name="scopetype"),
                existing_nullable=False,
            )
