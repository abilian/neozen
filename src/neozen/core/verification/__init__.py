"""Email verification module for NeoZen."""

from __future__ import annotations

from neozen.core.verification.email import (
    EmailVerificationError,
    EmailVerificationService,
    EmailVerificationTokenExpiredError,
    EmailVerificationTokenModel,
    EmailVerificationTokenNotFoundError,
    VerificationCooldownError,
)
from neozen.core.verification.email_change import (
    EmailChange,
    EmailChangeSender,
    EmailChangeService,
    EmailOwner,
    EmailTakenError,
)

__all__ = [
    "EmailChange",
    "EmailChangeSender",
    "EmailChangeService",
    "EmailOwner",
    "EmailTakenError",
    "EmailVerificationError",
    "EmailVerificationService",
    "EmailVerificationTokenExpiredError",
    "EmailVerificationTokenModel",
    "EmailVerificationTokenNotFoundError",
    "VerificationCooldownError",
]
