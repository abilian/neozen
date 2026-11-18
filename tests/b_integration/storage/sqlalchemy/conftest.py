"""The migration tests' database: SQLite, or the test server.

They run Alembic, which blocks, so they are sync tests: these fixtures
give them `empty_database_url`'s database without an async fixture.
"""

from __future__ import annotations

from pathlib import Path

import anyio
import pytest
from sqlalchemy import make_url

from tests.database import empty_database_url

_SYNC_DRIVERS = {
    "sqlite+aiosqlite": "sqlite",
    "postgresql+asyncpg": "postgresql+psycopg",
    "mysql+aiomysql": "mysql+pymysql",
}


@pytest.fixture
def async_url(tmp_path: Path) -> str:
    """An empty database's async URL."""
    return anyio.run(empty_database_url, tmp_path)


@pytest.fixture
def sync_url(async_url: str) -> str:
    """The same database, for a sync engine."""
    url = make_url(async_url)
    url = url.set(drivername=_SYNC_DRIVERS[url.drivername])
    return url.render_as_string(hide_password=False)
