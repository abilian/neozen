"""`SignInAttempt`: the sign-in limit the adapters and the console share."""

from __future__ import annotations

import pytest

from neozen.core.security import RateLimitConfig, RateLimiter
from neozen.core.security.rate_limit_store import InMemoryRateLimitStore
from neozen.web.rate_limit import SignInAttempt

MAX = 3


@pytest.fixture
def limiter() -> RateLimiter:
    return RateLimiter(RateLimitConfig(max_attempts=MAX), InMemoryRateLimitStore())


def _attempt(
    limiter: RateLimiter, account: str = "alice", ip: str = "1.2.3.4"
) -> SignInAttempt:
    return SignInAttempt.start(limiter, ip, account)


@pytest.mark.anyio
async def test_concurrent_guesses_at_one_account_pass_only_up_to_the_limit(
    limiter: RateLimiter,
) -> None:
    """All checked before any outcome is known, as parallel requests are."""
    attempts = [_attempt(limiter, ip=f"10.0.0.{n}") for n in range(10)]

    allowed = [(await attempt.check()).allowed for attempt in attempts]

    assert allowed.count(True) == MAX


@pytest.mark.anyio
async def test_a_success_clears_the_account(limiter: RateLimiter) -> None:
    for _ in range(MAX - 1):
        attempt = _attempt(limiter)
        await attempt.check()
        await attempt.record(success=False)
    attempt = _attempt(limiter)
    await attempt.check()
    await attempt.record(success=True)

    for _ in range(MAX):
        assert (await _attempt(limiter).check()).allowed


@pytest.mark.anyio
async def test_successes_dont_count_against_the_address(limiter: RateLimiter) -> None:
    """Colleagues behind one address sign in all day."""
    for n in range(MAX * 2):
        attempt = _attempt(limiter, account=f"user{n}")
        assert (await attempt.check()).allowed
        await attempt.record(success=True)


@pytest.mark.anyio
async def test_failures_from_one_address_trip_its_limit(limiter: RateLimiter) -> None:
    for n in range(MAX):
        attempt = _attempt(limiter, account=f"user{n}")
        assert (await attempt.check()).allowed
        await attempt.record(success=False)

    assert not (await _attempt(limiter, account="another").check()).allowed


@pytest.mark.anyio
async def test_an_account_named_like_an_address_key_is_still_cleared(
    limiter: RateLimiter,
) -> None:
    """The account is typed by the visitor: its name decides nothing."""
    for _ in range(MAX - 1):
        attempt = _attempt(limiter, account="x:ip:y")
        await attempt.check()
        await attempt.record(success=False)
    attempt = _attempt(limiter, account="x:ip:y")
    await attempt.check()
    await attempt.record(success=True)

    attempt = _attempt(limiter, account="x:ip:y", ip="5.6.7.8")
    assert (await attempt.check()).remaining_attempts == MAX - 1


@pytest.mark.anyio
async def test_an_account_has_one_count_whatever_its_spelling(
    limiter: RateLimiter,
) -> None:
    """On a case-insensitive lookup, each spelling got a count of its own."""
    spellings = ["Alice@X.org", "alice@x.org", "ALICE@x.ORG"]
    attempts = [
        _attempt(limiter, account=spellings[n % 3], ip=f"10.0.0.{n}") for n in range(10)
    ]

    allowed = [(await attempt.check()).allowed for attempt in attempts]

    assert allowed.count(True) == MAX
