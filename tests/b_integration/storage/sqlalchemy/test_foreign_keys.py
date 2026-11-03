"""SQLite enforces foreign keys on NeoZen's engines."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.storage.sqlalchemy.base import Base, create_engine
from neozen.storage.sqlalchemy.models import Session, Subject
from neozen.storage.sqlalchemy.repositories import SubjectRepository


@pytest.mark.anyio
async def test_deleting_a_subject_removes_its_sessions(tmp_path: Path) -> None:
    engine = create_engine(f"sqlite+aiosqlite:///{tmp_path / 'fk.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    now = datetime.now(UTC)
    async with AsyncSession(engine, expire_on_commit=False) as session:
        subject = Subject(id="s1", email="s1@example.com", is_active=True)
        session.add(subject)
        await session.flush()
        session.add(
            Session(
                token_hash="h",
                subject_id="s1",
                created_at=now,
                expires_at=now + timedelta(days=1),
                last_activity_at=now,
            )
        )
        await session.commit()

        await SubjectRepository(session=session).delete(subject)
        await session.commit()

        assert (await session.scalars(select(Session))).all() == []
    await engine.dispose()
