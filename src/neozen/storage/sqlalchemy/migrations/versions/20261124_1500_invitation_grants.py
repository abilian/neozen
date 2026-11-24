"""Invitations to an organization, and to roles in it or on resources

Revision ID: 0_13_invitation_grants
Revises: 0_13_organization_members
Create Date: 2026-11-24 15:00:00 UTC

`invitations` gets `organization_id`, `as_member` and `by_application`; the
roles an invitation gives are rows of `invitation_grants`.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_13_invitation_grants"
down_revision: str | None = "0_13_organization_members"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "invitations"
GRANTS = "invitation_grants"
ORGANIZATION = "fk_invitations_organization_id_organizations"
INDEX = "ix_invitations_organization_id"
_NAMES = {"fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s"}


def upgrade() -> None:
    """Add what is missing (a database made from the models has it all).

    The columns in place: on SQLite a batch would make the table again, and
    drop the old one with what refers to it.
    """
    inspector = sa.inspect(op.get_bind())
    columns = {c["name"] for c in inspector.get_columns(TABLE)}
    if "organization_id" not in columns:
        _add_organization_id()
        op.create_index(INDEX, TABLE, ["organization_id"])
    for name in ("as_member", "by_application"):
        if name not in columns:
            op.add_column(
                TABLE,
                sa.Column(
                    name, sa.Boolean(), server_default=sa.false(), nullable=False
                ),
            )
    if not inspector.has_table(GRANTS):
        op.create_table(
            GRANTS,
            sa.Column("id", sa.String(64), primary_key=True),
            sa.Column(
                "invitation_id",
                sa.String(64),
                sa.ForeignKey("invitations.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column(
                "role_id",
                sa.String(64),
                sa.ForeignKey("roles.id", ondelete="CASCADE"),
                nullable=False,
            ),
            sa.Column("scope_type", sa.String(16), nullable=False),
            sa.Column("scope_id", sa.String(64), nullable=False),
            sa.Column("resource_type", sa.String(64), nullable=True),
            sa.Index("ix_invitation_grants_invitation_id", "invitation_id"),
            sa.Index("ix_invitation_grants_scope", "scope_type", "scope_id"),
        )


def _add_organization_id() -> None:
    if op.get_bind().dialect.name == "sqlite":
        op.execute(
            f"ALTER TABLE {TABLE} ADD COLUMN organization_id VARCHAR(64) "
            f"CONSTRAINT {ORGANIZATION} REFERENCES organizations (id) "
            "ON DELETE SET NULL"
        )
        return
    op.add_column(TABLE, sa.Column("organization_id", sa.String(64), nullable=True))
    op.create_foreign_key(
        ORGANIZATION,
        TABLE,
        "organizations",
        ["organization_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    """Drop them, and the pending invitations to an organization or to roles:
    without what they give, and who may give it, they are nothing."""
    op.execute(
        "DELETE FROM invitations WHERE status = 'pending' AND (organization_id "
        "IS NOT NULL OR id IN (SELECT invitation_id FROM invitation_grants))"
    )
    op.drop_table(GRANTS)
    op.drop_index(INDEX, TABLE)
    # SQLite doesn't give back the name of a foreign key written in a column.
    with op.batch_alter_table(TABLE, naming_convention=_NAMES) as batch:
        batch.drop_constraint(ORGANIZATION, type_="foreignkey")
        for name in ("organization_id", "as_member", "by_application"):
            batch.drop_column(name)
