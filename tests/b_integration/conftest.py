"""Shared fixtures for integration tests."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from neozen.storage.sqlalchemy.base import Base, create_engine
from tests.database import empty_database_url


def create_test_database(db_path: str) -> tuple[AsyncEngine, async_sessionmaker]:
    """Create async SQLAlchemy engine and session factory for tests.

    Uses NullPool to avoid thread cleanup issues with aiosqlite.
    """
    db_url = f"sqlite+aiosqlite:///{db_path}"
    engine = create_async_engine(db_url, echo=False, poolclass=NullPool)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    return engine, session_factory


async def init_test_database(engine: AsyncEngine) -> None:
    """Initialize database tables."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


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
