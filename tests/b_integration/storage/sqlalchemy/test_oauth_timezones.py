"""The OAuth tables' times get a time zone on PostgreSQL."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text

from neozen.storage.sqlalchemy.schema import upgrade_schema
from tests.database import SERVER_URL, empty_database_url

pytestmark = [
    pytest.mark.anyio,
    pytest.mark.skipif(
        not (SERVER_URL or "").startswith("postgresql"),
        reason="only PostgreSQL has times without a time zone",
    ),
]


async def test_upgrade_gives_old_oauth_times_a_time_zone(tmp_path: Path) -> None:
    url = await empty_database_url(tmp_path)
    upgrade_schema(url)
    engine = create_engine(url.replace("+asyncpg", "+psycopg"))
    with engine.begin() as connection:
        # A database from before: times without a time zone.
        connection.execute(
            text(
                "ALTER TABLE oauth_grants ALTER COLUMN granted_at "
                "TYPE timestamp without time zone"
            )
        )
        connection.execute(
            text(
                "UPDATE neozen_alembic_version "
                "SET version_num = '0_10_totp_last_counter'"
            )
        )

    upgrade_schema(url)

    with engine.connect() as connection:
        [granted_at] = [
            column
            for column in inspect(connection).get_columns("oauth_grants")
            if column["name"] == "granted_at"
        ]
    engine.dispose()
    assert granted_at["type"].timezone
