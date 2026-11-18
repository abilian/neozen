"""What a single-use token's record says about using it now."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import pytest

from neozen.core.single_use import TokenState, token_state

NOW = datetime(2026, 11, 18, 12, 0, tzinfo=UTC)


@dataclass(frozen=True)
class Record:
    expires_at: datetime
    used_at: datetime | None = None


@pytest.mark.parametrize(
    ("record", "state"),
    [
        (Record(NOW + timedelta(seconds=1)), TokenState.USABLE),
        (Record(NOW), TokenState.EXPIRED),
        (Record(NOW - timedelta(seconds=1)), TokenState.EXPIRED),
        (Record(NOW + timedelta(hours=1), used_at=NOW), TokenState.USED),
        # Used wins over expired: the link was spent, whatever its age.
        (Record(NOW - timedelta(hours=1), used_at=NOW), TokenState.USED),
        # A naive time from SQLite or MariaDB is UTC.
        (Record(NOW.replace(tzinfo=None) + timedelta(minutes=1)), TokenState.USABLE),
    ],
)
def test_token_state(record: Record, state: TokenState) -> None:
    assert token_state(record, NOW) is state
