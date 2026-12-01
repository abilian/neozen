"""A sign-in stores its password's hash anew, over the hash it checked only."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Any

import anyio.from_thread
import pytest
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.factors.password import InvalidCredentialsError, create_password_factor
from neozen.core.identifiers.email import create_email_identifier
from neozen.storage.sqlalchemy.models import Subject
from neozen.storage.sqlalchemy.repositories import SubjectRepository

pytestmark = pytest.mark.anyio

CURRENT = PasswordHash((Argon2Hasher(), BcryptHasher()))


class ChangedWhileChecking:
    """Lets another request run while it checks, as the event loop does while
    a thread hashes."""

    def __init__(self, meanwhile: Callable[[], Coroutine[Any, Any, None]]) -> None:
        self.meanwhile = meanwhile

    def verify_and_update(
        self, password: str | bytes, hash: str | bytes
    ) -> tuple[bool, str | None]:
        result = CURRENT.verify_and_update(password, hash)
        anyio.from_thread.run(self.meanwhile)
        return result

    def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
        return CURRENT.hash(password, salt=salt)


async def test_a_password_changed_while_checking_the_former_stays(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """The sign-in wrote the former password back, rehashed."""
    async with session_factory() as session:
        session.add(
            Subject(
                id="dan",
                email="dan@example.com",
                hashed_password=BcryptHasher().hash("former"),  # to rehash
            )
        )
        await session.commit()
    new_hash = CURRENT.hash("new")

    async def change_password() -> None:
        async with session_factory() as session:
            await session.execute(
                update(Subject)
                .where(Subject.id == "dan")
                .values(hashed_password=new_hash)
            )
            await session.commit()

    async with session_factory() as session:
        subjects = SubjectRepository(session=session)
        factor = create_password_factor(
            create_email_identifier(subjects),
            subjects,
            ChangedWhileChecking(change_password),
        )
        with pytest.raises(InvalidCredentialsError):
            await factor.authenticate({
                "identifier": "dan@example.com",
                "password": "former",
            })
        await session.commit()

    async with session_factory() as session:
        stored = await session.get_one(Subject, "dan")
    assert stored.hashed_password == new_hash
