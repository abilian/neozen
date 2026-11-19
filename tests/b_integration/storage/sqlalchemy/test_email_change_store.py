"""EmailChangeService on NeoZen's SQL stores."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.verification import EmailChangeService, EmailTakenError
from neozen.storage.sqlalchemy import Subject, SubjectRepository
from neozen.storage.sqlalchemy.models import EmailChangeToken
from neozen.storage.sqlalchemy.repositories import EmailChangeTokenRepository

pytestmark = pytest.mark.anyio

Sessions = async_sessionmaker[AsyncSession]


@dataclass
class Outbox:
    links: dict[str, str] = field(default_factory=dict)
    notices: list[tuple[str, str]] = field(default_factory=list)

    async def send_email_change_email(
        self, email: str, token: str, expires_at: datetime
    ) -> bool:
        self.links[email] = token
        return True

    async def send_email_changed_email(self, email: str, new_email: str) -> bool:
        self.notices.append((email, new_email))
        return True


def _service(
    session: AsyncSession, outbox: Outbox
) -> EmailChangeService[EmailChangeToken, Subject]:
    return EmailChangeService(
        EmailChangeTokenRepository(session=session),
        SubjectRepository(session=session),
        "secret",
        email_sender=outbox,
    )


async def test_an_email_change_on_sql_storage(session_factory: Sessions) -> None:
    outbox = Outbox()
    async with session_factory() as session:
        subjects = SubjectRepository(session=session)
        await subjects.create(id="alice", email="alice@example.com")
        await subjects.create(id="bob", email="bob@example.com")
        await session.commit()

    async with session_factory() as session:
        service = _service(session, outbox)
        await service.request_change("alice", "Bob@Example.com")  # case differs
        await service.request_change("bob", "robert@example.com")
        await session.commit()
    assert list(outbox.links) == ["robert@example.com"]

    async with session_factory() as session:
        change = await _service(session, outbox).confirm_change(
            outbox.links["robert@example.com"]
        )
        await session.commit()

    async with session_factory() as session:
        bob = await SubjectRepository(session=session).get_one_by(id="bob")
        assert (change.old_email, bob.email) == (
            "bob@example.com",
            "robert@example.com",
        )
        assert outbox.notices == [("bob@example.com", "robert@example.com")]


async def test_a_taken_address_is_refused_on_confirmation(
    session_factory: Sessions,
) -> None:
    outbox = Outbox()
    async with session_factory() as session:
        subjects = SubjectRepository(session=session)
        await subjects.create(id="alice", email="alice@example.com")
        await _service(session, outbox).request_change("alice", "new@example.com")
        await subjects.create(id="carol", email="NEW@example.com")
        await session.commit()

    async with session_factory() as session:
        with pytest.raises(EmailTakenError):
            await _service(session, outbox).confirm_change(
                outbox.links["new@example.com"]
            )
