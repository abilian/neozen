"""The OAuth tables' times get a time zone on PostgreSQL.

SQLite and MariaDB have one datetime type, without a time zone: there the
migration changes nothing, and stored times stay as they were.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from alembic import command
from alembic.config import Config
from sqlalchemy import DateTime, Engine, create_engine, inspect, select
from sqlalchemy.pool import NullPool
from sqlalchemy.types import TypeEngine

from neozen.storage.sqlalchemy.base import Base
from neozen.storage.sqlalchemy.schema import MIGRATIONS

COLUMNS = {
    "oauth_clients": ("created_at", "updated_at"),
    "oauth_grants": ("granted_at",),
    "oauth_authorization_codes": ("expires_at",),
    "oauth_access_tokens": ("expires_at", "created_at", "revoked_at"),
    "oauth_refresh_tokens": ("expires_at", "created_at", "revoked_at"),
}
NOON = datetime(2026, 1, 1, 12)  # ruff: ignore[call-datetime-without-tzinfo]  a time stored without a zone


def _zoned(column_type: TypeEngine[Any]) -> bool:
    assert isinstance(column_type, DateTime)
    return column_type.timezone


def _time_zones(engine: Engine) -> set[bool]:
    inspector = inspect(engine)
    return {
        _zoned(column["type"])
        for table, names in COLUMNS.items()
        for column in inspector.get_columns(table)
        if column["name"] in names
    }


def test_upgrade_gives_old_oauth_times_a_time_zone(
    db_url: str, sync_db_url: str
) -> None:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    config.attributes["url"] = db_url
    engine = create_engine(sync_db_url, poolclass=NullPool)
    on_postgresql = engine.dialect.name == "postgresql"
    clients = Base.metadata.tables["oauth_clients"]
    command.upgrade(config, "0_15_password_stamps")  # 0.15's removals are one-way

    # A database from before: times without a time zone, a client from then.
    command.downgrade(config, "0_10_totp_last_counter")
    assert _time_zones(engine) == {False}
    with engine.begin() as connection:
        connection.execute(
            clients.insert().values(
                client_id="c", client_name="C", created_at=NOON, updated_at=NOON
            )
        )

    command.upgrade(config, "head")

    assert _time_zones(engine) == {on_postgresql}
    with engine.connect() as connection:
        row = connection.execute(select(clients.c.created_at, clients.c.updated_at))
        created_at, updated_at = row.one()
    noon = NOON.replace(tzinfo=UTC) if on_postgresql else NOON
    assert created_at == updated_at == noon
