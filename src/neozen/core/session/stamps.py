"""Whether a session still stands for the password it was opened with.

A sign-in that checked the old password can open its session just after a
password change ended the others. The session keeps a digest of the hash the
sign-in checked: once the subject's differs, it lets nobody in.
"""

from __future__ import annotations

import hashlib
import typing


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


__all__ = ["password_stamp", "stamp_holds", "subject_stamp"]
