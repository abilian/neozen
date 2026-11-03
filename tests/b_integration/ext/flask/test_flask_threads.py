"""The Flask adapter's `run_sync`, from several threads at once.

An async engine's pooled connections belong to the event loop that
opened them. `run_sync` runs every coroutine on one loop, so threads can
share an engine and its pool: a Dramatiq worker's, or a threaded server's.

On file SQLite by default. Set NEOZEN_TEST_POSTGRES_URL to an asyncpg URL
(``postgresql+asyncpg://localhost/neozen_test``) to run it on
PostgreSQL, where a connection used from the wrong loop fails.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

import neozen.storage.sqlalchemy.schema  # noqa: F401  side-effect: registers every table
from neozen.ext.flask import run_sync
from neozen.storage.sqlalchemy import SessionServiceFactory, role_service
from neozen.storage.sqlalchemy.base import Base
from neozen.storage.sqlalchemy.models import Subject

THREADS = 4
CALLS_PER_THREAD = 25
POSTGRES_URL = os.environ.get("NEOZEN_TEST_POSTGRES_URL")


@pytest.fixture(
    params=[
        "sqlite",
        pytest.param(
            "postgres",
            marks=pytest.mark.skipif(
                not POSTGRES_URL, reason="NEOZEN_TEST_POSTGRES_URL not set"
            ),
        ),
    ]
)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[AsyncEngine]:
    """A pooled engine, with NeoZen's tables, made on NeoZen's loop."""
    if request.param == "sqlite":
        url = f"sqlite+aiosqlite:///{tmp_path / 'threads.db'}"
    else:
        assert POSTGRES_URL is not None
        url = POSTGRES_URL
    engine = create_async_engine(url, pool_size=THREADS)

    async def create() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)

    run_sync(create())
    yield engine

    async def drop() -> None:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
        await engine.dispose()

    run_sync(drop())


def test_threads_share_one_pooled_engine(engine: AsyncEngine) -> None:
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    sessions = SessionServiceFactory(session_factory, "secret")

    async def setup() -> str:
        async with session_factory() as db:
            db.add(Subject(id="s1", email="alice@example.com"))
            roles = role_service(db)
            await roles.create_role("editor", ["article:edit"])
            await roles.assign_role("s1", "editor")
            await db.commit()
        return await sessions.create_session("s1")

    token = run_sync(setup())

    async def request_work() -> tuple[str | None, list[str]]:
        """What a request or a job does: its session, then its roles."""
        session = await sessions.validate_session(token)
        async with session_factory() as db:
            roles = await role_service(db).get_subject_roles("s1")
        return (session.subject_id if session else None), [r.name for r in roles]

    all_started = threading.Barrier(THREADS, timeout=10)
    errors: list[BaseException] = []
    results: list[tuple[str | None, list[str]]] = []

    def worker() -> None:
        try:
            all_started.wait()
            for _ in range(CALLS_PER_THREAD):
                results.append(run_sync(request_work()))
        except BaseException as e:  # ken: BLE001 collect for the main thread
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(THREADS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert results == [("s1", ["editor"])] * (THREADS * CALLS_PER_THREAD)
