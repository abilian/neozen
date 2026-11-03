"""Single-use tokens under concurrency, on the shipped repositories."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import anyio
import pytest
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from neozen.core.crypto import get_token_hash
from neozen.storage.sqlalchemy.base import Base
from neozen.storage.sqlalchemy.security_repositories import (
    SQLAlchemyMagicLinkTokenRepository,
    SQLAlchemyPasswordResetTokenRepository,
)

KEY = "k" * 32


@pytest.fixture
async def factory(tmp_path: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine: AsyncEngine = create_async_engine(
        f"sqlite+aiosqlite:///{tmp_path / 'single.db'}"
    )
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.mark.anyio
@pytest.mark.parametrize(
    "repository_class",
    [SQLAlchemyPasswordResetTokenRepository, SQLAlchemyMagicLinkTokenRepository],
)
async def test_mark_used_lets_one_through(
    factory: async_sessionmaker[AsyncSession], repository_class: type
) -> None:
    repository = repository_class(factory)
    now = datetime.now(UTC)
    extra = (
        {"email": "a@example.com"}
        if repository_class is SQLAlchemyMagicLinkTokenRepository
        else {}
    )
    token = await repository.create(
        subject_id="s1",
        token_hash=get_token_hash("t", KEY),
        created_at=now,
        expires_at=now + timedelta(hours=1),
        **extra,
    )
    results: list[bool] = []

    async def use() -> None:
        results.append(await repository.mark_used(token.id, now))

    async with anyio.create_task_group() as group:
        for _ in range(5):
            group.start_soon(use)

    assert sorted(results) == [False, False, False, False, True]
