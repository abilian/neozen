"""Single-use tokens under concurrency, on the shipped repositories."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
)

from neozen.core.crypto import get_token_hash
from neozen.core.factors.email_otp import EmailOTPConfig, EmailOTPFactor
from neozen.core.factors.magic_link import MagicLinkConfig, MagicLinkFactor
from neozen.storage.sqlalchemy.models import Subject
from neozen.storage.sqlalchemy.security_repositories import (
    SQLAlchemyEmailOTPCodeRepository,
    SQLAlchemyMagicLinkTokenRepository,
    SQLAlchemyPasswordResetTokenRepository,
)
from tests.concurrency import at_once

KEY = "k" * 32


@pytest.fixture
async def factory(
    session_factory: async_sessionmaker[AsyncSession],
) -> async_sessionmaker[AsyncSession]:
    async with session_factory() as session:
        session.add(Subject(id="s1", email="s1@example.com"))
        await session.commit()
    return session_factory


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


class Lookup:
    """The subjects table's current address of a subject."""

    def __init__(self, factory: async_sessionmaker[AsyncSession]) -> None:
        self.factory = factory

    async def get_email(self, subject_id: str) -> str | None:
        async with self.factory() as session:
            return await session.scalar(
                select(Subject.email).where(Subject.id == subject_id)
            )

    async def subject_exists(self, subject_id: str) -> bool:
        return await self.get_email(subject_id) is not None


class Outbox:
    def __init__(self) -> None:
        self.sent: list[Any] = []

    async def send(self, message: Any) -> None:
        self.sent.append(message)


def magic_links(factory: async_sessionmaker[AsyncSession], outbox: Outbox) -> Any:
    return MagicLinkFactor(
        MagicLinkConfig(link_base_url="https://app.example/magic"),
        SQLAlchemyMagicLinkTokenRepository(factory),
        Lookup(factory),
        outbox,
        KEY,
    )


def email_codes(factory: async_sessionmaker[AsyncSession], outbox: Outbox) -> Any:
    return EmailOTPFactor(
        EmailOTPConfig(),
        SQLAlchemyEmailOTPCodeRepository(factory),
        Lookup(factory),
        outbox,
        KEY,
    )


@pytest.mark.anyio
@pytest.mark.parametrize("factor", [magic_links, email_codes])
async def test_requests_at_once_send_at_most_the_pending_limit(
    factory: async_sessionmaker[AsyncSession], factor: Any
) -> None:
    """Each counted before the others had stored theirs: each sent one."""
    outbox = Outbox()
    sending = factor(factory, outbox)

    await at_once(*[lambda: sending.begin_authentication("s1")] * 10)

    assert len(outbox.sent) <= sending.config.max_pending_per_subject


@pytest.mark.anyio
@pytest.mark.parametrize("factor", [magic_links, email_codes])
async def test_a_secret_sent_to_a_former_address_opens_nothing(
    factory: async_sessionmaker[AsyncSession], factor: Any
) -> None:
    """The old mailbox may be someone else's now."""
    outbox = Outbox()
    sending = factor(factory, outbox)
    await sending.begin_authentication("s1")
    (message,) = outbox.sent
    secret = re.search(r"token=([\w-]+)|\b(\d{6})\b", message.body_text)
    assert secret is not None
    async with factory() as session:
        await session.execute(
            update(Subject).where(Subject.id == "s1").values(email="new@example.com")
        )
        await session.commit()

    assert not await sending.complete_authentication("s1", secret[1] or secret[2])


@pytest.mark.anyio
@pytest.mark.parametrize(
    "repository_class",
    [
        SQLAlchemyPasswordResetTokenRepository,
        SQLAlchemyMagicLinkTokenRepository,
        SQLAlchemyEmailOTPCodeRepository,
    ],
)
async def test_a_secret_expired_since_it_was_checked_isnt_claimed(
    factory: async_sessionmaker[AsyncSession], repository_class: type
) -> None:
    repository = repository_class(factory)
    now = datetime.now(UTC)
    extras: dict[type, dict[str, str]] = {
        SQLAlchemyPasswordResetTokenRepository: {"token_hash": "t"},
        SQLAlchemyMagicLinkTokenRepository: {"token_hash": "t", "email": "a@x.org"},
        SQLAlchemyEmailOTPCodeRepository: {"code_hash": "c", "email": "a@x.org"},
    }
    extra = extras[repository_class]
    secret = await repository.create(
        subject_id="s1", created_at=now, expires_at=now + timedelta(seconds=1), **extra
    )
    checked_at = now  # usable then
    await anyio.sleep(1.1)

    assert not await repository.mark_used(secret.id, checked_at)
