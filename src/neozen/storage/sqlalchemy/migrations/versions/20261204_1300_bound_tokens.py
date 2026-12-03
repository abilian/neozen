"""API tokens bound to an organization or a resource

Revision ID: 0_16_bound_tokens
Revises: 0_16_role_includes
Create Date: 2026-12-04 13:00:00 UTC

`api_tokens.scope_type`, `scope_id` and `resource_type` name the place a
token is bound to: then only its holder's global roles and those held there
count, and a resource elsewhere is refused. NULL in the rows already there:
tokens bound to nothing, as before.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_16_bound_tokens"
down_revision: str | None = "0_16_role_includes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TABLE = "api_tokens"
COLUMNS = {"scope_type": 16, "scope_id": 64, "resource_type": 64}


def upgrade() -> None:
    """Add the columns, unless the models made them."""
    present = {c["name"] for c in sa.inspect(op.get_bind()).get_columns(TABLE)}
    missing = {name: n for name, n in COLUMNS.items() if name not in present}
    if missing:
        with op.batch_alter_table(TABLE) as batch:
            for name, length in missing.items():
                batch.add_column(sa.Column(name, sa.String(length), nullable=True))


_tokens = sa.table(TABLE, sa.column("scope_type"), sa.column("revoked_at"))


def downgrade() -> None:
    """Drop the columns, once no bound token is in force: without them, it
    would reach all its holder may.

    Raises:
        RuntimeError: A bound token isn't revoked
    """
    bound = op.get_bind().scalar(
        sa
        .select(sa.func.count())
        .select_from(_tokens)
        .where(_tokens.c.scope_type.is_not(None), _tokens.c.revoked_at.is_(None))
    )
    if bound:
        msg = (
            f"{bound} API token(s) bound to a scope are in force: revoke them "
            "before downgrading, or they would reach all their holder may"
        )
        raise RuntimeError(msg)
    with op.batch_alter_table(TABLE) as batch:
        for name in COLUMNS:
            batch.drop_column(name)
