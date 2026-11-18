"""Email OTP: how many guesses an attacker gets."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from types import SimpleNamespace
from typing import Any

import pytest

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
