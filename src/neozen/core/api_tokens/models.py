"""Personal API tokens: what the service needs of a stored token."""

from __future__ import annotations

import typing
from datetime import datetime


class ApiTokenModel(typing.Protocol):
    """A person's token, for a program that calls an API in their name.

    Attributes:
        id: The token's id, for listing and revoking it.
        subject_id: Whose it is.
        name: What its holder called it.
        token_hash: Hex of the SHA-256 of the whole secret.
        hint: The secret's first characters, to recognize it in a list.
        scopes: The application's own names, separated by spaces.
        created_at: When it was issued.
        expires_at: When it stops working; None for never.
        last_used_at: When it was last validated, to the minute.
        revoked_at: When it was revoked; None while it isn't.
    """

    id: str
    subject_id: typing.Any
    name: str
    token_hash: str
    hint: str
    scopes: str
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked_at: datetime | None


class ApiTokenValidator(typing.Protocol):
    """What a framework extension asks of API tokens.

    `ApiTokenService` implements it, and so does
    `neozen.storage.sqlalchemy.ApiTokenServiceFactory`, which opens a
    database session per call.
    """

    @property
    def prefix(self) -> str:
        """What the host's tokens begin with."""
        ...

    async def validate(self, secret: str) -> ApiTokenModel:
        """The token, or `ApiTokenError` if it opens nothing."""
        ...


__all__ = ["ApiTokenModel", "ApiTokenValidator"]
