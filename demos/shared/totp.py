"""The TOTP factor's subject repository, shared by the demos."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import async_sessionmaker

from neozen.storage.sqlalchemy import SubjectRepository


class TOTPSubjectRepoAdapter:
    """For a module-level `TOTPFactor`: each call opens its own session,
    refetches the subject, writes and commits, then mirrors the change on
    the caller's subject object."""

    def __init__(self, session_factory: async_sessionmaker) -> None:
        self._sessions = session_factory

    async def update_obj(self, obj: Any, **data: Any) -> Any:
        async with self._sessions() as session:
            repo = SubjectRepository(session=session)
            updated = await repo.update_obj(await repo.get_one_by(id=obj.id), **data)
            await session.commit()
        for key, value in data.items():
            setattr(obj, key, value)
        return updated

    async def advance(self, obj: Any, field: str, value: Any) -> bool:
        """Decided in the database: one code passes once."""
        async with self._sessions() as session:
            repo = SubjectRepository(session=session)
            done = await repo.advance(await repo.get_one_by(id=obj.id), field, value)
            await session.commit()
        if done:
            setattr(obj, field, value)
        return done

    async def swap(self, obj: Any, field: str, expected: Any, value: Any) -> bool:
        """Decided in the database: an enrollment acts on the subject as it
        still is."""
        async with self._sessions() as session:
            repo = SubjectRepository(session=session)
            done = await repo.swap(
                await repo.get_one_by(id=obj.id), field, expected, value
            )
            await session.commit()
        if done:
            setattr(obj, field, value)
        return done
