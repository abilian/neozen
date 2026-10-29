"""Lowercase subject emails

Revision ID: 0_10_lowercase_emails
Revises: 0_10_oauth_client_options
Create Date: 2026-10-29 14:00:00 UTC

Subjects' emails are now stored and looked up in lowercase. This
lowercases the existing ones. If two subjects' emails differ only by
case, it stops and names them: merge or rename one, then run it again.

SQLite's ``lower()`` folds ASCII letters only, so on SQLite an address
with a capital outside ASCII keeps it and has to be fixed by hand.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_10_lowercase_emails"
down_revision: str | None = "0_10_oauth_client_options"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Lowercase every subject's email, unless two would collide."""
    bind = op.get_bind()
    clashes = bind.execute(
        sa.text(
            "SELECT lower(email) FROM subjects GROUP BY lower(email) "
            "HAVING count(*) > 1"
        )
    ).scalars()
    if clashing := sorted(clashes):
        msg = (
            "Subjects whose emails differ only by case: "
            f"{', '.join(clashing)}. Merge or rename them, then upgrade again."
        )
        raise RuntimeError(msg)
    bind.execute(
        sa.text("UPDATE subjects SET email = lower(email) WHERE email != lower(email)")
    )


def downgrade() -> None:
    """Nothing to undo: the original case is gone."""
