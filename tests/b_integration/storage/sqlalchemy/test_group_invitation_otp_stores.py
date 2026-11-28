"""Groups, invitations and email OTP codes, on NeoZen's SQL stores."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.factors.email_otp import EmailOTPConfig, EmailOTPFactor
from neozen.core.groups import (
    GroupRole,
    GroupService,
    InvitationConfig,
    InvitationService,
    InvitationStatus,
)
from neozen.core.groups.invitations import InvitationAlreadyUsedError
from neozen.core.groups.service import GroupNotFoundError
from neozen.storage.sqlalchemy import SubjectRepository
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
    InvitationRepository,
)
from neozen.storage.sqlalchemy.security_repositories import (
    SQLAlchemyEmailOTPCodeRepository,
)
from tests.conftest import USES_WHAT_GOES

pytestmark = pytest.mark.anyio

Sessions = async_sessionmaker[AsyncSession]


async def _subjects(session_factory: Sessions, *names: str) -> None:
    async with session_factory() as session:
        for name in names:
            await SubjectRepository(session=session).create(
                id=name, email=f"{name}@example.com"
            )
        await session.commit()


def _groups(session: AsyncSession) -> GroupService[Any, Any]:
    return GroupService(
        GroupRepository(session=session), GroupMembershipRepository(session=session)
    )


@USES_WHAT_GOES
async def test_a_group_and_its_members(session_factory: Sessions) -> None:
    await _subjects(session_factory, "alice", "bob")
    async with session_factory() as session:
        groups = _groups(session)
        group = await groups.create_group("eng", owner_id="alice")
        await groups.add_member(group.id, "bob", actor_id="alice")
        await groups.add_member(group.id, "bob", actor_id="alice")  # held once
        await groups.change_role(group.id, "bob", GroupRole.ADMIN, actor_id="alice")
        await groups.update_group(group.id, description="Engineering")
        await session.commit()

    async with session_factory() as session:
        groups = _groups(session)
        found = await groups.get_group_by_name("eng")
        members = await groups.list_members(group.id)
        bobs = await groups.list_groups_for_subject("bob")

        assert found is not None
        assert (found.description, found.created_by) == ("Engineering", "alice")
        assert {(m.subject_id, m.role) for m in members} == {
            ("alice", "owner"),
            ("bob", "admin"),
        }
        assert all(m.joined_at is not None for m in members)
        assert [m.group_id for m in bobs] == [group.id]

        await groups.remove_member(group.id, "bob", actor_id="alice")
        await groups.delete_group(group.id)
        await session.commit()

    async with session_factory() as session:
        with pytest.raises(GroupNotFoundError):
            await _groups(session).get_group(group.id)


def _invitations(session: AsyncSession) -> InvitationService[Any]:
    return InvitationService(
        InvitationConfig(), InvitationRepository(session=session), "key"
    )


@USES_WHAT_GOES
async def test_an_invitation_is_accepted_once(session_factory: Sessions) -> None:
    await _subjects(session_factory, "alice", "carol")
    async with session_factory() as session:
        invitations = _invitations(session)
        _, token = await invitations.create_invitation(
            "Carol@Example.com", invited_by="alice", group_ids=["g1"]
        )
        other, _ = await invitations.create_invitation("dave@example.com")
        await session.commit()

    async with session_factory() as session:
        invitations = _invitations(session)
        pending = await invitations.list_pending_for_email("carol@example.com")
        details = await invitations.accept_invitation(token, accepted_by="carol")
        await invitations.revoke_invitation(other.id)
        await session.commit()

    assert [i.email for i in pending] == ["carol@example.com"]
    assert details.group_ids == ["g1"]
    async with session_factory() as session:
        invitations = _invitations(session)
        with pytest.raises(InvitationAlreadyUsedError):
            await invitations.accept_invitation(token, accepted_by="carol")
        assert await invitations.list_pending() == []
        revoked = await InvitationRepository(session=session).get_by_id(other.id)
        assert revoked is not None
        assert revoked.status == InvitationStatus.REVOKED


@dataclass
class Emails:
    """The subject's address, and what was sent to it."""

    sent: list[Any] = field(default_factory=list)

    async def get_email(self, subject_id: str) -> str | None:
        return f"{subject_id}@example.com"

    async def subject_exists(self, subject_id: str) -> bool:
        return True

    async def send(self, message: Any) -> None:
        self.sent.append(message)

    def last_code(self) -> str:
        return self.sent[-1].subject.rsplit(" ", 1)[-1]


def _factor(session_factory: Sessions, emails: Emails, **config: Any) -> EmailOTPFactor:
    return EmailOTPFactor(
        EmailOTPConfig(max_pending_per_subject=3, max_attempts=5, **config),
        SQLAlchemyEmailOTPCodeRepository(session_factory),
        emails,
        emails,
        code_hash_key="k",
    )


async def test_an_emailed_code_signs_in_once(session_factory: Sessions) -> None:
    await _subjects(session_factory, "alice")
    emails = Emails()
    factor = _factor(session_factory, emails)
    await factor.begin_authentication("alice")
    code = emails.last_code()

    assert not await factor.complete_authentication("alice", "000000x")
    assert await factor.complete_authentication("alice", code)
    assert not await factor.complete_authentication("alice", code)


@pytest.mark.parametrize(
    "lifetime", [timedelta(minutes=10), timedelta(0)], ids=["spent", "expired"]
)
async def test_codes_spent_or_expired_buy_no_more_guesses(
    session_factory: Sessions, lifetime: timedelta
) -> None:
    await _subjects(session_factory, "alice")
    emails = Emails()
    factor = _factor(session_factory, emails, code_lifetime=lifetime)

    for _ in range(10):
        await factor.begin_authentication("alice")
        for _ in range(6):
            await factor.complete_authentication("alice", "not-it")

    assert len(emails.sent) == 3


async def test_concurrent_guesses_are_each_counted(session_factory: Sessions) -> None:
    await _subjects(session_factory, "alice")
    codes = SQLAlchemyEmailOTPCodeRepository(session_factory)
    emails = Emails()
    await _factor(session_factory, emails).begin_authentication("alice")
    code = await codes.get_latest_pending("alice", datetime.now(UTC))
    assert code is not None
    counts: list[int] = []

    async def guess() -> None:
        counts.append(await codes.increment_attempts(code.id))

    async with anyio.create_task_group() as tasks:
        for _ in range(8):
            tasks.start_soon(guess)

    assert sorted(counts) == list(range(1, 9))


async def test_a_revoked_invitation_cant_be_accepted_from_a_stale_read(
    session_factory: Sessions,
) -> None:
    """The SQL store settles an invitation once."""
    await _subjects(session_factory, "alice", "carol")
    async with session_factory() as session:
        invitation, token = await _invitations(session).create_invitation(
            "carol@example.com", invited_by="alice"
        )
        await session.commit()

    async with session_factory() as accepting, session_factory() as revoking:
        await _invitations(accepting).validate_token(token)  # read while pending
        await _invitations(revoking).revoke_invitation(invitation.id)
        await revoking.commit()

        with pytest.raises(InvitationAlreadyUsedError):
            await _invitations(accepting).accept_invitation(token, accepted_by="carol")
        await accepting.commit()

    async with session_factory() as session:
        stored = await InvitationRepository(session=session).get_by_id(invitation.id)
        assert stored is not None
        assert stored.status == InvitationStatus.REVOKED
