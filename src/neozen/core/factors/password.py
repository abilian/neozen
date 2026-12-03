"""Password authentication factor for NeoZen."""

from __future__ import annotations

import typing

from anyio import to_thread
from pwdlib.exceptions import UnknownHashError
from pydantic import BaseModel, ValidationError

from neozen.core.exceptions import InvalidRequestError, NeoZenException
from neozen.core.identifiers.base import IdentifierProtocol, InvalidIdentifierFormat
from neozen.core.repository import DoesNotExist, RepositoryProtocol
from neozen.core.subject import Subject


class PasswordFactorError(NeoZenException):
    """Base exception for password factor errors."""


class InvalidCredentialsError(PasswordFactorError):
    """Raised when the provided credentials are invalid."""

    def __init__(self) -> None:
        super().__init__("Invalid credentials provided.")


class PasswordHasherProtocol(typing.Protocol):
    """Protocol for password hashers."""

    def verify_and_update(
        self, password: str | bytes, hash: str | bytes
    ) -> tuple[bool, str | None]:
        """Verify a password and optionally return an updated hash."""
        ...  # pragma: no cover

    def hash(
        self,
        password: str | bytes,
        *,
        salt: bytes | None = None,
    ) -> str:
        """Hash a password."""
        ...  # pragma: no cover


async def verify_hash(
    hasher: PasswordHasherProtocol, secret: str, hashed: str
) -> tuple[bool, str | None]:
    """`hasher.verify_and_update`, off the event loop: hashing is slow on purpose.

    A hash no hasher reads (a scheme dropped since it was stored) matches
    nothing, after a hash all the same, so it takes as long as a wrong secret.
    """
    try:
        return await to_thread.run_sync(hasher.verify_and_update, secret, hashed)
    except UnknownHashError:
        await to_thread.run_sync(hasher.hash, secret)
        return False, None


class PasswordSubjectModel(Subject):
    """Subject model with hashed password field."""

    hashed_password: str | None


class PasswordSubjectStorage[S](RepositoryProtocol[S], typing.Protocol):
    """Where the factor finds and updates subjects."""

    async def swap(
        self, obj: S, field: str, expected: typing.Any, value: typing.Any
    ) -> bool:
        """See `ClaimingRepositoryProtocol.swap`. Required: a sign-in stores
        its rehash over the hash it checked only."""
        ...


class PasswordAuthenticateRequest(BaseModel):
    """Request model for password authentication."""

    identifier: typing.Any
    password: str


class PasswordEnrollRequest(BaseModel):
    """Request model for password enrollment."""

    password: str


class PasswordFactor[S: PasswordSubjectModel]:
    """Password-based authentication factor.

    Supports:
    - Password verification with timing-safe error handling
    - Automatic password hash upgrades
    - Password enrollment for new users
    - Refusal of inactive subjects

    `active_attribute` names the subject's boolean "account enabled"
    attribute (`is_active` by default, `None` to skip the check). An
    inactive subject gets the same error, after the same hashing work,
    as a wrong password, so the response does not reveal that the
    account exists but is disabled.
    """

    def __init__(
        self,
        identifier: IdentifierProtocol[S],
        subject_storage: PasswordSubjectStorage[S],
        hasher: PasswordHasherProtocol,
        *,
        active_attribute: str | None = "is_active",
    ) -> None:
        self.identifier = identifier
        self.subject_storage = subject_storage
        self.hasher = hasher
        self.active_attribute = active_attribute

    async def authenticate(self, payload: dict[str, typing.Any]) -> S:
        """Authenticate a subject using their identifier and password.

        Args:
            payload: Dictionary containing 'identifier' and 'password' fields.

        Returns:
            The authenticated subject.

        Raises:
            InvalidRequestError: If the request payload is invalid.
            InvalidCredentialsError: If the credentials are invalid.

        """
        try:
            request = PasswordAuthenticateRequest.model_validate(payload)
        except ValidationError as e:
            raise InvalidRequestError.from_validation_error(e) from e

        try:
            identifier = await self.identifier.parse_identifier(request.identifier)
        except InvalidIdentifierFormat as e:
            raise InvalidRequestError([
                {
                    "type": "value_error",
                    "loc": ("identifier",),
                    "msg": e.message,
                    "input": request.identifier,
                }
            ]) from e

        try:
            subject = await self.identifier.get_by_identifier(identifier)
        except DoesNotExist:
            subject = None
        if subject is None or subject.hashed_password is None:
            # Hash anyway, so an unknown account takes as long as a wrong
            # password (as Django does: https://code.djangoproject.com/ticket/20760)
            await to_thread.run_sync(self.hasher.hash, request.password)
            raise InvalidCredentialsError

        is_valid, updated_hash = await verify_hash(
            self.hasher, request.password, subject.hashed_password
        )

        # Checked after the hash, so that an inactive subject costs the
        # same as a wrong password.
        if not is_valid or not self._is_active(subject):
            raise InvalidCredentialsError

        if updated_hash is None:
            return subject
        checked = subject.hashed_password
        # Over the hash checked only: a password changed meanwhile stays.
        if await self.subject_storage.swap(
            subject, "hashed_password", checked, updated_hash
        ):
            return subject
        return await self._stored_meanwhile(identifier, checked, request.password)

    async def _stored_meanwhile(
        self, identifier: typing.Any, checked: str, password: str
    ) -> S:
        """The subject, if the hash stored since the check is of this password.

        Another sign-in rehashing it too stored it, and this one stands. A
        new password, or a storage that serves the row as this request first
        read it (the same hash), fails it.

        Raises:
            InvalidCredentialsError: Not this password, or can't tell.
        """
        try:
            subject = await self.identifier.get_by_identifier(identifier)
        except DoesNotExist:
            raise InvalidCredentialsError from None
        stored = subject.hashed_password
        if stored is None or stored == checked or not self._is_active(subject):
            raise InvalidCredentialsError
        is_valid, _ = await verify_hash(self.hasher, password, stored)
        if not is_valid:
            raise InvalidCredentialsError
        return subject

    async def enroll(self, subject: S, payload: dict[str, typing.Any]) -> S:
        """Enroll a password for a subject.

        Args:
            subject: The subject to enroll.
            payload: Dictionary containing 'password' field.

        Returns:
            The updated subject.

        Raises:
            InvalidRequestError: If the request payload is invalid.

        """
        try:
            request = PasswordEnrollRequest.model_validate(payload)
        except ValidationError as e:
            raise InvalidRequestError.from_validation_error(e) from e

        hashed_password = await to_thread.run_sync(self.hasher.hash, request.password)

        subject = await self.subject_storage.update_obj(
            subject, hashed_password=hashed_password
        )

        return subject

    def _is_active(self, subject: S) -> bool:
        return subject_is_active(subject, self.active_attribute, "PasswordFactor")


def subject_is_active(
    subject: object, active_attribute: str | None, owner: str
) -> bool:
    """Whether `subject` is enabled, read from its `active_attribute`.

    `None` skips the check. A subject without the attribute is a wiring
    error, reported in the name of `owner`, the class asking.
    """
    if active_attribute is None:
        return True
    try:
        return bool(getattr(subject, active_attribute))
    except AttributeError as e:
        msg = (
            f"{owner}: subject {type(subject).__name__} has no "
            f"{active_attribute!r} attribute; pass "
            "active_attribute=<name> (or None to skip the check)"
        )
        raise AttributeError(msg) from e


def create_password_factor(
    identifier: IdentifierProtocol[typing.Any],
    subject_storage: PasswordSubjectStorage[typing.Any],
    hasher: PasswordHasherProtocol,
    *,
    active_attribute: str | None = "is_active",
) -> PasswordFactor[typing.Any]:
    """Create a PasswordFactor without generic type constraints.

    Use this when your User model structurally matches PasswordSubjectModel
    (has hashed_password, id, is_active fields) but doesn't inherit from it.

    Example:
        factor = create_password_factor(
            identifier=email_identifier,
            subject_storage=my_user_repo_adapter,
            hasher=my_hasher,
        )
    """
    return PasswordFactor(
        identifier=identifier,
        subject_storage=subject_storage,
        hasher=hasher,
        active_attribute=active_attribute,
    )


__all__ = [
    "InvalidCredentialsError",
    "PasswordAuthenticateRequest",
    "PasswordEnrollRequest",
    "PasswordFactor",
    "PasswordFactorError",
    "PasswordHasherProtocol",
    "PasswordSubjectModel",
    "PasswordSubjectStorage",
    "create_password_factor",
    "subject_is_active",
    "verify_hash",
]
