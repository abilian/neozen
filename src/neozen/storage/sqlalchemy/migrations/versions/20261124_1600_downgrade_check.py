"""What 0.13's downgrade refuses, checked before anything is undone

Revision ID: 0_13_downgrade_check
Revises: 0_13_invitation_grants
Create Date: 2026-11-24 16:00:00 UTC

`0_13_scoped_roles` refuses to downgrade while roles are in organizations or
on resources with a type. On SQLite each revision commits apart: by then, the
invitations' grants and the memberships would be gone.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_13_downgrade_check"
down_revision: str | None = "0_13_invitation_grants"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_assignments = sa.table(
    "role_assignments", sa.column("scope_type"), sa.column("resource_type")
)


def upgrade() -> None:
    """Nothing to do."""


def downgrade() -> None:
    """Refused while there are roles that the older versions don't know."""
    others = op.get_bind().scalar(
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
