"""Shared fixtures for integration tests."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Iterator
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

from neozen.storage.sqlalchemy.base import create_engine
from neozen.storage.sqlalchemy.schema import prepare_schema
from tests.database import empty_database_url


@pytest.fixture(autouse=True)  # ruff: ignore[pytest-fixture-autouse]  # ken: every Litestar app started in a test does it
def _root_logging_restored() -> Iterator[None]:
    """Put back the root logger's handlers once the test is over.

    A Litestar app adds one at startup, writing to the `sys.stderr` of the
    moment: a test's captured output, closed after it, so later log records
    fail ("--- Logging error ---") into another test's stderr.
    """
    handlers = list(logging.root.handlers)
    yield
    logging.root.handlers[:] = handlers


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
    # As the console and `neozen serve` do: every table, whichever model
    # modules the tests so far happened to import.
    await prepare_schema(engine)
    yield engine
    await engine.dispose()


@pytest.fixture
def session_factory(async_engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(async_engine, expire_on_commit=False)
