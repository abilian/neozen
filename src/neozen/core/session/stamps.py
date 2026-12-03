"""Whether a session still stands for the password it was opened with.

A sign-in that checked the old password can open its session just after a
password change ended the others. The session keeps a digest of the hash the
sign-in checked: once the subject's differs, it lets nobody in.
"""

from __future__ import annotations

import hashlib
import typing

if typing.TYPE_CHECKING:
    from neozen.core.session.models import SessionModel
    from neozen.core.subject import SubjectLike


class _Sessions(typing.Protocol):
    async def revoke_all_sessions(
        self, subject_id: str, *, except_token_hash: str | None = None
    ) -> int: ...

    async def stamp_session(self, token_hash: str, password_stamp: str) -> None: ...


def password_stamp(hashed_password: str | None) -> str:
    """A digest of the stored hash; it changes whenever the password does."""
    return hashlib.sha256((hashed_password or "").encode()).hexdigest()


def subject_stamp(subject: object) -> str | None:
    """The stamp of `subject`'s password; None if it has no `hashed_password`
    to tell (an application's own user object, say)."""
    if not hasattr(subject, "hashed_password"):
        return None
    return password_stamp(typing.cast("str | None", subject.hashed_password))


def stamp_holds(session: object, subject: object) -> bool:
    """Whether `session` still stands for `subject`'s password.

    True when either can't tell: a session opened without a stamp, or a
    subject without a `hashed_password`.
    """
    stamp = getattr(session, "password_stamp", None)
    current = subject_stamp(subject)
    return stamp is None or current is None or stamp == current


async def keep_session(
    sessions: _Sessions, session: SessionModel, subject: SubjectLike
) -> int:
    """After a password change: end the subject's other sessions, and let
    this one stand for `subject`'s password as this request holds it.

    `subject` is the one the session was opened for, given to `login_user`:
    its id is the session's, whatever its type (a UUID, its text). Not read
    again: the stored hash may be one this request never saw, set by
    another since this one checked the session, or not yet committed by
    this one.

    Returns:
        The number of sessions revoked.

    Raises:
        ValueError: `subject` is not the session's.
    """
    if str(subject.id) != str(session.subject_id):
        msg = "Pass the session's own subject: the one given to login_user."
        raise ValueError(msg)
    revoked = await sessions.revoke_all_sessions(
        session.subject_id, except_token_hash=session.token_hash
    )
    stamp = subject_stamp(subject)
    if stamp is not None:
        await sessions.stamp_session(session.token_hash, stamp)
    return revoked


__all__ = ["keep_session", "password_stamp", "stamp_holds", "subject_stamp"]
