"""EmailChangeService on in-memory storage."""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta

import pytest

from neozen.core.verification import (
    EmailChange,
    EmailChangeService,
    EmailTakenError,
    EmailVerificationTokenExpiredError,
    EmailVerificationTokenNotFoundError,
    VerificationCooldownError,
)
from tests.conftest import MockStorage


@dataclasses.dataclass
class Token:
    token_hash: str
    email: str
    subject_id: str
    expires_at: datetime
    used_at: datetime | None
    created_at: datetime


@dataclasses.dataclass
class Person:
    id: str
    email: str


@dataclasses.dataclass
class Outbox:
    links: dict[str, str] = dataclasses.field(default_factory=dict)
    notices: list[tuple[str, str]] = dataclasses.field(default_factory=list)

    async def send_email_change_email(
        self, email: str, token: str, expires_at: datetime
    ) -> bool:
        self.links[email] = token
        return True

    async def send_email_changed_email(self, email: str, new_email: str) -> bool:
        self.notices.append((email, new_email))
        return True


@pytest.fixture
def tokens() -> MockStorage[Token]:
    return MockStorage(Token, [])


@pytest.fixture
def subjects() -> MockStorage[Person]:
    return MockStorage(
        Person, [Person("s1", "old@example.com"), Person("s2", "taken@example.com")]
    )


@pytest.fixture
def outbox() -> Outbox:
    return Outbox()


@pytest.fixture
def service(
    tokens: MockStorage[Token], subjects: MockStorage[Person], outbox: Outbox
) -> EmailChangeService[Token, Person]:
    return EmailChangeService(tokens, subjects, "secret", email_sender=outbox)


async def _age(tokens: MockStorage[Token], by: timedelta) -> None:
    for record in await tokens.get_many_by():
        record.created_at -= by
        record.expires_at -= by


@pytest.mark.anyio
class TestEmailChange:
    async def test_the_email_changes_once_the_new_address_confirms(
        self,
        service: EmailChangeService[Token, Person],
        subjects: MockStorage[Person],
        outbox: Outbox,
    ) -> None:
        await service.request_change("s1", "new@example.com")
        assert (await subjects.get_one_by(id="s1")).email == "old@example.com"

        change = await service.confirm_change(outbox.links["new@example.com"])

        assert change == EmailChange("s1", "old@example.com", "new@example.com")
        assert (await subjects.get_one_by(id="s1")).email == "new@example.com"
        assert outbox.notices == [("old@example.com", "new@example.com")]

    async def test_a_link_works_once(
        self, service: EmailChangeService[Token, Person], outbox: Outbox
    ) -> None:
        await service.request_change("s1", "new@example.com")
        await service.confirm_change(outbox.links["new@example.com"])

        with pytest.raises(EmailVerificationTokenNotFoundError):
            await service.confirm_change(outbox.links["new@example.com"])

    async def test_an_expired_link_fails(
        self,
        service: EmailChangeService[Token, Person],
        tokens: MockStorage[Token],
        outbox: Outbox,
    ) -> None:
        await service.request_change("s1", "new@example.com")
        await _age(tokens, timedelta(days=2))

        with pytest.raises(EmailVerificationTokenExpiredError):
            await service.confirm_change(outbox.links["new@example.com"])

    async def test_confirming_spends_the_subjects_other_links(
        self,
        service: EmailChangeService[Token, Person],
        tokens: MockStorage[Token],
        outbox: Outbox,
    ) -> None:
        await service.request_change("s1", "first@example.com")
        await _age(tokens, timedelta(minutes=2))
        await service.request_change("s1", "second@example.com")

        await service.confirm_change(outbox.links["second@example.com"])

        with pytest.raises(EmailVerificationTokenNotFoundError):
            await service.confirm_change(outbox.links["first@example.com"])

    async def test_a_taken_address_answers_as_a_free_one_and_gets_no_link(
        self,
        service: EmailChangeService[Token, Person],
        tokens: MockStorage[Token],
        outbox: Outbox,
    ) -> None:
        await service.request_change("s1", "taken@example.com")

        assert outbox.links == {}
        assert await tokens.count() == 1  # stored, so the cooldown holds too
        with pytest.raises(VerificationCooldownError):
            await service.request_change("s1", "free@example.com")

    async def test_an_address_taken_after_the_request_is_refused(
        self,
        service: EmailChangeService[Token, Person],
        subjects: MockStorage[Person],
        outbox: Outbox,
    ) -> None:
        await service.request_change("s1", "new@example.com")
        await subjects.create(id="s3", email="new@example.com")

        with pytest.raises(EmailTakenError):
            await service.confirm_change(outbox.links["new@example.com"])
        assert (await subjects.get_one_by(id="s1")).email == "old@example.com"

    async def test_requests_wait_for_the_cooldown_per_subject(
        self,
        service: EmailChangeService[Token, Person],
        tokens: MockStorage[Token],
    ) -> None:
        await service.request_change("s1", "new@example.com")

        with pytest.raises(VerificationCooldownError):
            await service.request_change("s1", "other@example.com")
        await service.request_change("s2", "new@example.com")  # another subject
        await _age(tokens, timedelta(minutes=2))
        await service.request_change("s1", "other@example.com")
