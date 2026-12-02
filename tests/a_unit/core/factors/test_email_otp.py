"""Email OTP: how many guesses an attacker gets."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from types import SimpleNamespace
from typing import Any

import pytest

from neozen.core.factors import email_otp
from neozen.core.factors.email_otp import EmailOTPConfig, EmailOTPFactor

CONFIG = EmailOTPConfig(max_pending_per_subject=3, max_attempts=5)


class Codes:
    """The repository protocol, in memory."""

    def __init__(self) -> None:
        self.codes: list[SimpleNamespace] = []

    async def create(self, **kwargs: Any) -> SimpleNamespace:
        code = SimpleNamespace(id=str(len(self.codes)), **kwargs)
        self.codes.append(code)
        return code

    async def get_latest_pending(
        self, subject_id: str, now: datetime
    ) -> SimpleNamespace | None:
        pending = [
            c
            for c in self.codes
            if c.subject_id == subject_id and c.used_at is None and c.expires_at > now
        ]
        return pending[-1] if pending else None

    async def mark_used(self, code_id: str, used_at: datetime) -> bool:
        code = self.codes[int(code_id)]
        if code.used_at is not None:
            return False
        code.used_at = used_at
        return True

    async def arm(self, code_id: str) -> bool:
        code = self.codes[int(code_id)]
        if code.used_at is not None:
            return False
        code.attempts = 0
        return True

    async def increment_attempts(self, code_id: str) -> int:
        self.codes[int(code_id)].attempts += 1
        return self.codes[int(code_id)].attempts

    async def count_pending(self, subject_id: str, since: datetime) -> int:
        return sum(
            c.subject_id == subject_id and c.used_at is None and c.created_at >= since
            for c in self.codes
        )

    async def invalidate_all(self, subject_id: str) -> int:
        return 0


class Emails:
    async def get_email(self, subject_id: str) -> str | None:
        return "alice@example.com"

    async def subject_exists(self, subject_id: str) -> bool:
        return True


@dataclass
class Outbox:
    sent: list[Any] = field(default_factory=list)

    async def send(self, message: Any) -> None:
        self.sent.append(message)


@pytest.mark.anyio
async def test_burning_codes_doesnt_buy_more_guesses() -> None:
    """Wrong guesses spend a code; asking for another must not reset them."""
    outbox = Outbox()
    factor = EmailOTPFactor(CONFIG, Codes(), Emails(), outbox, code_hash_key="k")

    for _ in range(10):
        await factor.begin_authentication("alice")
        for _ in range(CONFIG.max_attempts + 1):
            await factor.complete_authentication("alice", "not-it")

    assert len(outbox.sent) == CONFIG.max_pending_per_subject


@pytest.mark.anyio
async def test_a_spent_code_fails_even_when_right() -> None:
    outbox = Outbox()
    factor = EmailOTPFactor(CONFIG, Codes(), Emails(), outbox, code_hash_key="k")
    await factor.begin_authentication("alice")
    right = outbox.sent[0].subject.rsplit(" ", 1)[-1]

    for _ in range(CONFIG.max_attempts):
        await factor.complete_authentication("alice", "not-it")

    assert not await factor.complete_authentication("alice", right)


@pytest.mark.anyio
async def test_a_request_over_the_limit_buys_no_guess(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Its code, stored before the count, was the one to guess until the
    request withdrew it: each request over the limit bought guesses."""
    monkeypatch.setattr(email_otp, "_generate_code", lambda _length: "123456")
    guesses: list[bool] = []

    class GuessedWhileCounting(Codes):
        armed = False

        async def count_pending(self, subject_id: str, since: datetime) -> int:
            if self.armed:
                guesses.append(await factor.complete_authentication("alice", "123456"))
            return await super().count_pending(subject_id, since)

    codes, outbox = GuessedWhileCounting(), Outbox()
    factor = EmailOTPFactor(CONFIG, codes, Emails(), outbox, code_hash_key="k")
    for _ in range(CONFIG.max_pending_per_subject):
        await factor.begin_authentication("alice")
    codes.armed = True

    await factor.begin_authentication("alice")

    assert guesses == [False]
    assert len(outbox.sent) == CONFIG.max_pending_per_subject


@pytest.mark.anyio
async def test_a_sign_in_during_a_request_frees_no_place_for_it() -> None:
    """The sign-in spent the codes another request had counted, which then
    sent its own, though over the limit."""
    outbox = Outbox()

    class SignedInWhileCounting(Codes):
        async def count_pending(self, subject_id: str, since: datetime) -> int:
            pending = await super().count_pending(subject_id, since)
            for code in self.codes:  # `invalidate_all`, by a sign-in
                code.used_at = code.used_at or code.created_at
            return pending

    factor = EmailOTPFactor(
        CONFIG, SignedInWhileCounting(), Emails(), outbox, code_hash_key="k"
    )
    await factor.begin_authentication("alice")

    assert outbox.sent == []
