"""After a password change, the request keeps its session for the new one."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

import pytest

from neozen.core.session import keep_session, password_stamp

pytestmark = pytest.mark.anyio

ID = uuid.UUID("12345678-1234-5678-1234-567812345678")


@dataclass
class Sessions:
    """The sessions of every subject, as token hash -> (subject, stamp)."""

    rows: dict[str, tuple[str, str | None]] = field(default_factory=dict)

    async def revoke_all_sessions(
        self, subject_id: str, *, except_token_hash: str | None = None
    ) -> int:
        ended = [
            token
            for token, (holder, _) in self.rows.items()
            if holder == subject_id and token != except_token_hash
        ]
        for token in ended:
            del self.rows[token]
        return len(ended)

    async def stamp_session(self, token_hash: str, password_stamp: str) -> None:
        holder, _ = self.rows[token_hash]
        self.rows[token_hash] = (holder, password_stamp)


@dataclass
class User:
    id: Any
    hashed_password: str = "new-hash"


@dataclass
class Session:
    """What `keep_session` reads of the current session."""

    subject_id: str
    token_hash: str


def _session(subject_id: str, token_hash: str) -> Any:
    return Session(subject_id, token_hash)


def _sessions() -> Sessions:
    return Sessions({
        "mine": (str(ID), "old"),
        "stolen": (str(ID), "old"),
        "theirs": ("someone-else", "old"),
    })


@pytest.mark.parametrize("its_id", [ID, str(ID)], ids=["uuid", "text"])
async def test_the_session_s_subject_whatever_the_type_of_its_id(its_id: Any) -> None:
    sessions = _sessions()

    revoked = await keep_session(sessions, _session(str(ID), "mine"), User(its_id))

    assert revoked == 1
    assert sessions.rows == {
        "mine": (str(ID), password_stamp("new-hash")),
        "theirs": ("someone-else", "old"),
    }


async def test_another_subject_changes_nothing() -> None:
    sessions = _sessions()

    with pytest.raises(ValueError, match="own subject"):
        await keep_session(sessions, _session(str(ID), "mine"), User("someone-else"))

    assert sessions.rows == _sessions().rows
