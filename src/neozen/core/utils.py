"""Core utilities for NeoZen."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime
from typing import Any, ClassVar, Protocol


class DataclassInstance(Protocol):
    """Any dataclass instance (typeshed's, which lives in a private module)."""

    __dataclass_fields__: ClassVar[dict[str, Any]]


def hex_id() -> str:
    """A random 32-hex-digit ID."""
    return secrets.token_hex(16)


def generate_id() -> str:
    """Generate a unique ID.

    Returns:
        A unique string ID.
    """
    return str(uuid.uuid4())


def ensure_utc(dt: datetime) -> datetime:
    """The same time, in UTC.

    Handles offset-naive datetimes from databases by assuming UTC.

    Args:
        dt: A datetime that may or may not have timezone info.

    Returns:
        Datetime with UTC timezone.
    """
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


__all__ = ["ensure_utc", "generate_id"]
