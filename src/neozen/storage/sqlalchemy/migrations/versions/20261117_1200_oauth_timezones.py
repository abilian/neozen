"""OAuth times with their time zone

Revision ID: 0_10_oauth_timezones
Revises: 0_10_totp_last_counter
Create Date: 2026-11-17 12:00:00 UTC

The OAuth tables kept their times without a time zone, unlike every other
table, and PostgreSQL refused NeoZen's (UTC, time-zone-aware) values for
them. On PostgreSQL, the columns become ``timestamp with time zone``, the
stored values read as UTC. SQLite and MariaDB have one datetime type
either way: nothing changes there.
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0_10_oauth_timezones"
down_revision: str | None = "0_10_totp_last_counter"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_COLUMNS = {
    "oauth_clients": ("created_at", "updated_at"),
    "oauth_grants": ("granted_at",),
    "oauth_authorization_codes": ("expires_at",),
    "oauth_access_tokens": ("expires_at", "created_at", "revoked_at"),
    "oauth_refresh_tokens": ("expires_at", "created_at", "revoked_at"),
}


def upgrade() -> None:
    """On PostgreSQL, give the columns still without one a time zone."""
    _convert(with_time_zone=True)


def downgrade() -> None:
    """On PostgreSQL, take the time zone off again, keeping UTC times."""
    _convert(with_time_zone=False)


def _convert(*, with_time_zone: bool) -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    new_type = f"timestamp {'with' if with_time_zone else 'without'} time zone"
    for table, names in _COLUMNS.items():
        types = {
            column["name"]: column["type"]
            for column in sa.inspect(bind).get_columns(table)
        }
        for name in names:
            column_type = types[name]
            assert isinstance(column_type, sa.DateTime)
            if column_type.timezone != with_time_zone:
                # Either way, the stored times are UTC.
                op.execute(
                    f"ALTER TABLE {table} ALTER COLUMN {name} TYPE {new_type} "
                    f"USING {name} AT TIME ZONE 'UTC'"
                )
