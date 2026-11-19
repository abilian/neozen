"""Rate limit responses, for every framework adapter."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from neozen.core.security import RateLimiter, RateLimitResult

# When a denial carries no retry_after.
DEFAULT_RETRY_AFTER = 60

LIMIT_EXCEEDED = "Rate limit exceeded. Please try again later."


def retry_after_seconds(result: RateLimitResult) -> int:
    """Seconds before the client may try again."""
    if result.retry_after is None:
        return DEFAULT_RETRY_AFTER
    return int(result.retry_after.total_seconds())


def rate_limit_headers(result: RateLimitResult, limit: int) -> dict[str, str]:
    """``X-RateLimit-*`` headers for a response, allowed or not."""
    headers = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(result.remaining_attempts),
    }
    if result.reset_at:
        headers["X-RateLimit-Reset"] = str(int(result.reset_at.timestamp()))
    return headers


def too_many_requests(
    result: RateLimitResult, limit: int, message: str = LIMIT_EXCEEDED
) -> tuple[dict[str, object], dict[str, str]]:
    """Body and headers of the 429 response for a denied request."""
    retry_after = retry_after_seconds(result)
    body: dict[str, object] = {
        "error": "Too Many Requests",
        "message": message,
        "retry_after": retry_after,
    }
    headers = {"Retry-After": str(retry_after), **rate_limit_headers(result, limit)}
    return body, headers


@dataclass(frozen=True)
class SignInAttempt:
    """One sign-in through the limiter: check it, then record how it went.

    Counted per client IP and per account tried, separately
    (`RateLimiter.make_keys`). The account's count is taken by `check`,
    before the password is checked, so concurrent guesses at one account
    can't all pass on the same count; a success clears it. Only the
    handler knows the outcome (a wrong password is often a 200
    re-rendering the form): an attempt it doesn't report as a success
    counts against the address, a success doesn't.
    """

    limiter: RateLimiter
    address_keys: list[str]
    account_keys: list[str]

    @classmethod
    def start(
        cls,
        limiter: RateLimiter,
        ip_address: str | None,
        subject_id: str | None = None,
        action: str = "login",
    ) -> SignInAttempt:
        """The attempt from `ip_address` on the account `subject_id`.

        The account is folded to lowercase: it is usually the email typed,
        and on a case-insensitive lookup each spelling would otherwise get
        a count of its own.
        """
        account = subject_id.lower() if subject_id else None
        return cls(
            limiter,
            limiter.make_keys(ip_address, None, action),
            limiter.make_keys(None, account, action),
        )

    async def check(self) -> RateLimitResult:
        """Whether the attempt may go ahead; it counts against the account."""
        result = await self.limiter.check_all(self.address_keys)
        for key in self.account_keys:
            if not result.allowed:
                break
            result = await self.limiter.check(key, increment=True)
        return result

    async def record(self, *, success: bool) -> None:
        """Count the outcome the handler reported."""
        if success:
            for key in self.account_keys:
                await self.limiter.record_attempt(key, success=True)
        else:
            for key in self.address_keys:
                await self.limiter.record_attempt(key, success=False)


__all__ = [
    "DEFAULT_RETRY_AFTER",
    "LIMIT_EXCEEDED",
    "SignInAttempt",
    "rate_limit_headers",
    "retry_after_seconds",
    "too_many_requests",
]
