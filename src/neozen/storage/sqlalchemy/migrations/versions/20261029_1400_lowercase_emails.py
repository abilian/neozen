"""Lowercase subject emails

Revision ID: 0_10_lowercase_emails
Revises: 0_10_oauth_client_options
Create Date: 2026-10-29 14:00:00 UTC

Subjects' emails are now stored and looked up in lowercase. This
lowercases the existing ones. If two subjects' emails differ only by
case, it stops and names them: merge or rename one, then run it again.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

from neozen.storage.sqlalchemy.schema import lowercase_emails

# revision identifiers, used by Alembic.
revision: str = "0_10_lowercase_emails"
down_revision: str | None = "0_10_oauth_client_options"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Lowercase every subject's email, unless two would collide."""
    lowercase_emails(op.get_bind())


def downgrade() -> None:
    """Nothing to undo: the original case is gone."""
