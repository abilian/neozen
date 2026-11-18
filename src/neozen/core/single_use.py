"""Whether a single-use token (a magic link, a reset link) can be used now.

The decision is pure; claiming the token, which settles a race between two
requests, stays with the repository (`mark_used`).
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Protocol

from neozen.core.utils import ensure_utc


class SingleUseRecord(Protocol):
    """What the decision reads of a stored token."""

    @property
    def expires_at(self) -> datetime: ...

    @property
    def used_at(self) -> datetime | None: ...


class TokenState(Enum):
    """What a token's record says about using it now."""

    USED = "used"
    EXPIRED = "expired"
    USABLE = "usable"


def token_state(record: SingleUseRecord, now: datetime) -> TokenState:
    """The state of `record` at `now`; used wins over expired."""
    if record.used_at is not None:
        return TokenState.USED
    if ensure_utc(record.expires_at) <= now:
        return TokenState.EXPIRED
    return TokenState.USABLE


__all__ = ["SingleUseRecord", "TokenState", "token_state"]
