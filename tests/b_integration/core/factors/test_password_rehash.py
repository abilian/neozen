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
    """Lets another request run while it first checks, as the event loop does
    while a thread hashes."""

    def __init__(self, meanwhile: Callable[[], Coroutine[Any, Any, None]]) -> None:
        self.meanwhile: Callable[[], Coroutine[Any, Any, None]] | None = meanwhile

    def verify_and_update(
        self, password: str | bytes, hash: str | bytes
    ) -> tuple[bool, str | None]:
        result = CURRENT.verify_and_update(password, hash)
        if self.meanwhile is not None:
            anyio.from_thread.run(self.meanwhile)
            self.meanwhile = None  # one other request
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


async def test_two_sign_ins_rehashing_at_once_both_pass(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """The other stored a hash of the same password: this one's swap fails,
    and its sign-in stands, with the hash stored."""
    async with session_factory() as session:
        session.add(
            Subject(
                id="dan",
                email="dan@example.com",
                hashed_password=BcryptHasher().hash("same"),  # to rehash
            )
        )
        await session.commit()
    theirs = CURRENT.hash("same")

    async def rehash_too() -> None:
        async with session_factory() as session:
            await session.execute(
                update(Subject)
                .where(Subject.id == "dan")
                .values(hashed_password=theirs)
            )
            await session.commit()

    async with session_factory() as session:
        subjects = SubjectRepository(session=session)
        factor = create_password_factor(
            create_email_identifier(subjects),
            subjects,
            ChangedWhileChecking(rehash_too),
        )
        subject = await factor.authenticate({
            "identifier": "dan@example.com",
            "password": "same",
        })
        await session.commit()

    assert subject.hashed_password == theirs  # what the session is stamped with
    async with session_factory() as session:
        stored = await session.get_one(Subject, "dan")
    assert stored.hashed_password == theirs
