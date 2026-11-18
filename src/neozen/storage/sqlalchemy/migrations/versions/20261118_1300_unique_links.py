"""One social account per provider identity, one membership per group

Revision ID: 0_10_unique_links
Revises: 0_10_oauth_code_used_at
Create Date: 2026-11-18 13:00:00 UTC

`social_accounts` gets a unique (provider_id, provider_user_id) and
`group_memberships` a unique (group_id, subject_id): the services
looked them up as unique after checking, then inserting, and two
concurrent requests could add a second row. If there already are
duplicates, it stops and names them: remove the extra rows, then run
it again.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_10_unique_links"
down_revision: str | None = "0_10_oauth_code_used_at"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# table: (constraint, columns)
CONSTRAINTS = {
    "social_accounts": (
        "uq_social_accounts_provider_user",
        ["provider_id", "provider_user_id"],
    ),
    "group_memberships": ("uq_group_memberships_member", ["group_id", "subject_id"]),
}


def upgrade() -> None:
    """Add each constraint if missing (the baseline creates them)."""
    connection = op.get_bind()
    inspector = sa.inspect(connection)
    for table, (name, columns) in CONSTRAINTS.items():
        if name in {c["name"] for c in inspector.get_unique_constraints(table)}:
            continue
        keys: list[sa.ColumnClause[object]] = [sa.column(c) for c in columns]
        duplicates = connection.execute(
            sa
            .select(*keys)
            .select_from(sa.table(table))
            .group_by(*keys)
            .having(sa.func.count() > 1)
        ).all()
        if duplicates:
            named = "; ".join(" ".join(map(str, row)) for row in duplicates)
            msg = (
                f"Duplicate {table} ({', '.join(columns)}): {named}. "
                "Remove the extra rows, then upgrade again."
            )
            raise RuntimeError(msg)
        with op.batch_alter_table(table) as batch:
            batch.create_unique_constraint(name, columns)


def downgrade() -> None:
    """Drop the constraints."""
    for table, (name, _) in CONSTRAINTS.items():
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint(name, type_="unique")
