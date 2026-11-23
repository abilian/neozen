"""SCIM users on NeoZen's `subjects` table.

`SCIMSubjectAdapter` is the `neozen.core.scim.SubjectAdapter` of the SQL
storage: what an identity provider (Entra ID, Okta…) provisions becomes
a subject.

- `id` is the subject's, a UUID.
- `userName` is the subject's email, the address NeoZen signs it in
  with; `emails` is that one address.
- `active` is `is_active`. DELETE deactivates the subject rather than
  deleting it, so its grants and history stay; a deactivated subject
  signs nobody in, by cookie or by token.
- A `password`, if the provider sends one, is hashed and replaces the
  subject's.
- The other attributes (names, `externalId`, phone numbers) have no
  column, and aren't kept.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from email_validator import EmailNotValidError, validate_email

from neozen.core.scim.errors import SCIMNotFoundError, SCIMValidationError
from neozen.core.scim.models import Email, User
from neozen.core.utils import generate_id
from neozen.storage.base import DoesNotExist

if TYPE_CHECKING:
    from pwdlib import PasswordHash

    from neozen.storage.sqlalchemy.models import Subject
    from neozen.storage.sqlalchemy.repositories import SubjectRepository


class SCIMSubjectAdapter:
    """SCIM users as subjects; see the module's docstring for the mapping."""

    def __init__(self, subjects: SubjectRepository, hasher: PasswordHash) -> None:
        self.subjects = subjects
        self.hasher = hasher

    async def create(self, user: User) -> User:
        subject = await self.subjects.create(
            id=generate_id(),
            email=_email(user.user_name),
            is_active=user.active is not False,
            is_verified=False,
            **self._password(user),
        )
        return _to_scim(subject)

    async def get(self, user_id: str) -> User | None:
        subject = await self._subject(user_id)
        return None if subject is None else _to_scim(subject)

    async def get_by_username(self, user_name: str) -> User | None:
        try:
            subject = await self.subjects.get_one_by(email=user_name.lower())
        except DoesNotExist:
            return None
        return _to_scim(subject)

    async def update(self, user_id: str, user: User) -> User:
        subject = await self._existing(user_id)
        updated = await self.subjects.update_obj(
            subject,
            email=_email(user.user_name),
            is_active=user.active is not False,
            **self._password(user),
        )
        return _to_scim(updated)

    async def delete(self, user_id: str) -> None:
        await self.subjects.update_obj(await self._existing(user_id), is_active=False)

    async def list_all(self) -> list[User]:
        # ponytail: every subject, filtered by the service; SQL filters if a
        # directory grows past what one request reads comfortably.
        return [_to_scim(s) for s in await self.subjects.get_many_by()]

    def _password(self, user: User) -> dict[str, Any]:
        if not user.password:
            return {}
        return {
            "hashed_password": self.hasher.hash(user.password),
            "password_changed_at": datetime.now(UTC),
        }

    async def _subject(self, user_id: str) -> Subject | None:
        try:
            return await self.subjects.get_one_by(id=user_id)
        except DoesNotExist:
            return None

    async def _existing(self, user_id: str) -> Subject:
        subject = await self._subject(user_id)
        if subject is None:
            msg = f"User {user_id} not found"
            raise SCIMNotFoundError(msg)
        return subject


def _email(user_name: str) -> str:
    """The subject's email: `userName`, which must be an address."""
    try:
        return validate_email(user_name, check_deliverability=False).normalized.lower()
    except EmailNotValidError as e:
        msg = f"userName must be an email address: {e}"
        raise SCIMValidationError(msg) from e


def _to_scim(subject: Subject) -> User:
    return User(
        id=subject.id,
        user_name=subject.email,
        active=subject.is_active,
        emails=[Email(value=subject.email, primary=True)],
    )


__all__ = ["SCIMSubjectAdapter"]
