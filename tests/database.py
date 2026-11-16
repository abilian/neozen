"""The database the storage tests run on.

SQLite by default, one file per test. With ``NEOZEN_TEST_DATABASE_URL``
set (an async URL: ``postgresql+asyncpg://...``, ``mysql+aiomysql://...``),
those tests run on that server instead, emptied before each test: see
``tests/docker/README.md``.
"""

from __future__ import annotations

import os
from pathlib import Path

from sqlalchemy import Connection, MetaData, text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

SERVER_URL = os.environ.get("NEOZEN_TEST_DATABASE_URL") or None


async def empty_database_url(tmp_path: Path) -> str:
    """The async URL of an empty database for one test."""
    if SERVER_URL is None:
        return f"sqlite+aiosqlite:///{tmp_path / 'neozen.db'}"
    engine = create_async_engine(SERVER_URL, poolclass=NullPool)
    async with engine.begin() as connection:
        await connection.run_sync(_drop_everything)
    await engine.dispose()
    return SERVER_URL


def _drop_everything(connection: Connection) -> None:
    if connection.dialect.name == "postgresql":
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
        return
    connection.execute(text("SET FOREIGN_KEY_CHECKS = 0"))
    tables = MetaData()
    tables.reflect(connection)
    tables.drop_all(connection)
    connection.execute(text("SET FOREIGN_KEY_CHECKS = 1"))
