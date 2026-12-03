"""Repository protocol and exceptions for NeoZen.

This module defines the repository abstraction that storage backends implement.
Core modules should import from here, not from neozen.storage.
"""

from __future__ import annotations

import typing

from neozen.core.exceptions import NeoZenException


class RepositoryError(NeoZenException):
    """Base exception for all repository-related errors."""


class DoesNotExist(RepositoryError):
    """Error raised when a requested object does not exist."""

    def __init__(self) -> None:
        message = "The requested object does not exist."
        super().__init__(message)


@typing.runtime_checkable
class ReadableRepositoryProtocol[Model](typing.Protocol):
    """Protocol for read-only repository operations.

    Consumers that only need to look up objects can depend on this
    narrower interface instead of the full RepositoryProtocol.
    """

    async def get_one_by(self, **filters: typing.Any) -> Model:
        """Retrieve an object by arbitrary filters.

        Raises:
            DoesNotExist: If the object does not exist.

        Returns:
            The retrieved object.
        """
        ...

    async def get_many_by(
        self,
        *,
        offset: int = 0,
        limit: int | None = None,
        **filters: typing.Any,
    ) -> list[Model]:
        """Retrieve multiple objects by arbitrary filters.

        Returns:
            A list of matching objects.
        """
        ...

    async def count(self, **filters: typing.Any) -> int:
        """Count objects matching the given filters."""
        ...

    async def exists(self, **filters: typing.Any) -> bool:
        """Check if any object exists matching the given filters."""
        ...


@typing.runtime_checkable
class WritableRepositoryProtocol[Model](typing.Protocol):
    """Protocol for write repository operations.

    Consumers that need to create/update/delete objects can depend
    on this interface.
    """

    async def create(self, **data: typing.Any) -> Model:
        """Create a new object.

        Returns:
            The created object.
        """
        ...

    async def update_obj(self, obj: Model, **data: typing.Any) -> Model:
        """Update an existing object.

        Returns:
            The updated object.
        """
        ...

    async def delete(self, obj: Model) -> None:
        """Delete an object.

        Raises:
            DoesNotExist: If the object was already gone. Implementations
                decide this in the database, so of two concurrent deletes
                exactly one succeeds (single-use codes rely on it).
        """
        ...


class RepositoryProtocol[Model](
    ReadableRepositoryProtocol[Model],
    WritableRepositoryProtocol[Model],
    typing.Protocol,
):
    """Full repository protocol combining read and write operations.

    This is the original interface. Existing code that depends on
    RepositoryProtocol continues to work unchanged.
    """

    model_type: type[Model]


class ClaimingRepositoryProtocol[Model](RepositoryProtocol[Model], typing.Protocol):
    """A repository that can also claim a field: what single-use things need.

    Only the components that consume one-time things ask for it, so other
    repositories need not implement `claim`.
    """

    async def claim(self, obj: Model, field: str, value: typing.Any) -> bool:
        """Set `field`, if it is still NULL in the database.

        Single-use things rely on this: implementations decide it in the
        database, so of two concurrent claims exactly one succeeds.

        Returns:
            Whether this call set it. `obj` is updated if so.
        """
        ...

    async def swap(
        self, obj: Model, field: str, expected: typing.Any, value: typing.Any
    ) -> bool:
        """Set `field` to `value`, if it still holds `expected` in the
        database: a write that a concurrent one can't undo. `expected=None`
        matches NULL.

        It counts the row it matched, changed or not, so `expected == value`
        checks the stored value: the TOTP factor checks a secret so. The
        check holds while the row stays locked, until the transaction ends:
        the factor's later writes must share it, as they do on one
        SQLAlchemy session. A MySQL driver must report matched rows
        (`CLIENT_FOUND_ROWS`, which SQLAlchemy's dialects set).

        Returns:
            Whether the row held `expected`. `obj` is updated if so.
        """
        ...


__all__ = [
    "ClaimingRepositoryProtocol",
    "DoesNotExist",
    "ReadableRepositoryProtocol",
    "RepositoryError",
    "RepositoryProtocol",
    "WritableRepositoryProtocol",
]
