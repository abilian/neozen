"""EmailVerificationService on in-memory storage."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta

import pytest

from neozen.core.crypto import get_token_hash
from neozen.core.verification import (
    EmailVerificationService,
    EmailVerificationTokenExpiredError,
    EmailVerificationTokenNotFoundError,
    VerificationCooldownError,
)
from tests.conftest import MockStorage

KEY = "secret"


@dataclasses.dataclass
class Token:
    token_hash: str
    email: str
    subject_id: str
    expires_at: datetime
    used_at: datetime | None
    created_at: datetime


@pytest.fixture
def storage() -> MockStorage[Token]:
    return MockStorage(Token, [])


@pytest.fixture
def service(storage: MockStorage[Token]) -> EmailVerificationService[Token]:
    return EmailVerificationService(storage, KEY, cooldown=timedelta(seconds=60))


async def _record(storage: MockStorage[Token], token: str) -> Token:
    return await storage.get_one_by(token_hash=get_token_hash(token, key=KEY))


@pytest.mark.anyio
class TestEmailVerification:
    async def test_a_token_verifies_once(
        self, service: EmailVerificationService[Token]
    ) -> None:
        token = await service.create_token("a@example.com", "s1")

        record = await service.verify_token(token)

        assert token.startswith("nz_ev_")
        assert (record.email, record.subject_id) == ("a@example.com", "s1")
        with pytest.raises(EmailVerificationTokenNotFoundError):
            await service.verify_token(token)

    async def test_an_unknown_token_is_not_found(
        self, service: EmailVerificationService[Token]
    ) -> None:
        with pytest.raises(EmailVerificationTokenNotFoundError):
            await service.verify_token("nz_ev_nope")

    async def test_an_expired_token_is_refused(
        self,
        service: EmailVerificationService[Token],
        storage: MockStorage[Token],
    ) -> None:
        token = await service.create_token("a@example.com", "s1")
        (await _record(storage, token)).expires_at = datetime.now(UTC) - timedelta(
            seconds=1
        )

        with pytest.raises(EmailVerificationTokenExpiredError):
            await service.verify_token(token)

    async def test_a_resend_waits_for_the_cooldown(
        self,
        service: EmailVerificationService[Token],
        storage: MockStorage[Token],
    ) -> None:
        await service.create_token("a@example.com", "s1")

        with pytest.raises(VerificationCooldownError) as refused:
            await service.resend_verification("a@example.com", "s1")
        assert 0 < refused.value.seconds_remaining <= 60
        await service.create_token("b@example.com", "s2")  # other addresses aren't held
        await service.create_token("a@example.com", "s1", skip_cooldown=True)

        for record in await storage.get_many_by(email="a@example.com"):
            record.created_at -= timedelta(minutes=2)
        await service.resend_verification("a@example.com", "s1")

    async def test_invalidating_an_address_spends_its_tokens(
        self, service: EmailVerificationService[Token]
    ) -> None:
        old = await service.create_token("a@example.com", "s1")
        other = await service.create_token("b@example.com", "s2")

        await service.invalidate_tokens_for_email("a@example.com")

        with pytest.raises(EmailVerificationTokenNotFoundError):
            await service.verify_token(old)
        await service.verify_token(other)
