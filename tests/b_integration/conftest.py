"""Shared fixtures for integration tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import anyio
import pytest
from sqlalchemy import make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
)
from sqlalchemy.pool import NullPool

from neozen.storage.sqlalchemy.base import Base, create_engine
from tests.database import empty_database_url


@pytest.fixture
def db_url(tmp_path: Path) -> str:
    """`database_url`, for a synchronous test (a `TestClient`, the CLI)."""
    return anyio.run(empty_database_url, tmp_path)


_SYNC_DRIVERS = {
    "sqlite+aiosqlite": "sqlite",
    "postgresql+asyncpg": "postgresql+psycopg",
    "mysql+aiomysql": "mysql+pymysql",
}


@pytest.fixture
def sync_db_url(db_url: str) -> str:
    """The same database, for a sync engine (Alembic, inspection)."""
    url = make_url(db_url)
    url = url.set(drivername=_SYNC_DRIVERS[url.drivername])
    return url.render_as_string(hide_password=False)


@pytest.fixture
async def database_url(tmp_path: Path) -> str:
    """An empty database: SQLite, or `NEOZEN_TEST_DATABASE_URL`'s server."""
    return await empty_database_url(tmp_path)


@pytest.fixture
async def async_engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    """An engine on an empty database with NeoZen's tables.

    NeoZen's own engine, so SQLite checks foreign keys as the servers do.
    No pool: a pooled connection stays bound to the event loop that
    opened it.
    """
    engine = create_engine(database_url, poolclass=NullPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest.fixture
def session_factory(async_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(async_engine, expire_on_commit=False)
