"""Deleting expired rows: sessions, tokens, codes, sign-in states.

Nothing else deletes them: each table keeps every row it was given. An
expired row serves no check (a replayed code or refresh token is refused
as expired as well as used), so it can go once it has expired.

Not here: the rate limiter's attempts and locks, which it prunes itself;
expired role assignments and invitations, which the console shows; and
refresh tokens without an expiry.
"""

from __future__ import annotations

import typing
from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete

from neozen.storage.sqlalchemy.models import (
    EmailChangeToken,
    EmailVerificationToken,
    OAuthState,
    Session,
    WebAuthnChallenge,
)
from neozen.storage.sqlalchemy.oauth_models import (
    OAuthAccessToken,
    OAuthAuthorizationCode,
    OAuthRefreshToken,
)
from neozen.storage.sqlalchemy.security_models import (
    EmailOTPCode,
    MagicLinkToken,
    PasswordResetToken,
)

if TYPE_CHECKING:
    from sqlalchemy.engine import CursorResult
    from sqlalchemy.ext.asyncio import AsyncSession

# Each with its expires_at column.
EXPIRING: tuple[Any, ...] = (
    Session,
    OAuthAuthorizationCode,
    OAuthAccessToken,
    OAuthRefreshToken,
    OAuthState,
    WebAuthnChallenge,
    MagicLinkToken,
    EmailOTPCode,
    PasswordResetToken,
    EmailVerificationToken,
    EmailChangeToken,
)


async def purge_expired(session: AsyncSession, before: datetime) -> dict[str, int]:
    """Delete the rows that expired before `before`; the count per table.

    The caller commits.
    """
    counts = {}
    for model in EXPIRING:
        # A NULL expires_at (a refresh token that never expires) compares
        # as unknown, and stays.
        statement = delete(model).where(model.expires_at < before)
        result = typing.cast("CursorResult[Any]", await session.execute(statement))
        counts[model.__tablename__] = result.rowcount
    return counts


__all__ = ["EXPIRING", "purge_expired"]
