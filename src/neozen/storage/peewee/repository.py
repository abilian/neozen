"""Peewee repository implementation.

Peewee is a synchronous ORM: each operation runs in a worker thread, on
a connection opened and closed for it. So an in-memory SQLite database
(`:memory:`) doesn't work here: each operation would get a new, empty one.
"""

from __future__ import annotations

import typing

import peewee
from anyio import to_thread

from neozen.core.repository import DoesNotExist, RepositoryProtocol


class PeeweeRepository[Model: peewee.Model]:
    """Repository implementation for Peewee models (see the module's note)."""

    model_type: type[Model]

    def __init__(self, database: peewee.Database) -> None:
        """Initialize with a Peewee database connection.

        Args:
            database: The Peewee database instance.
        """
        self.database = database

    async def _run_sync[R](self, func: typing.Callable[[], R]) -> R:
        """Run `func` in a worker thread, on a connection opened for it.

        Peewee's connections belong to a thread: one opened there and left
        open would stay so as long as the thread.
        """

        def run() -> R:
            with self.database.connection_context():
                return func()

        return await to_thread.run_sync(run)

    def _select(self, filters: dict[str, typing.Any]) -> peewee.ModelSelect[Model]:
        """The rows matching `filters`; a None value matches NULL."""
        query = self.model_type.select()
        for key, value in filters.items():
            query = query.where(getattr(self.model_type, key) == value)
        return query

    async def get_one_by(self, **filters: typing.Any) -> Model:
        """Get one model by filters, raises DoesNotExist if not found."""

        def _get_one() -> Model:
            try:
                return self.model_type.get(**filters)
            except peewee.DoesNotExist as e:
                raise DoesNotExist from e

        return await self._run_sync(_get_one)

    async def get_many_by(
        self,
        *,
        offset: int = 0,
        limit: int | None = None,
        **filters: typing.Any,
    ) -> list[Model]:
        """Get multiple models by filters with pagination support."""

        def _get_many() -> list[Model]:
            query = self._select(filters)
            # In key order: pages neither repeat nor skip rows.
            query = query.order_by(self.model_type._meta.primary_key)
            if offset > 0:
                query = query.offset(offset)
            if limit is not None:
                query = query.limit(limit)
            return list(query)

        return await self._run_sync(_get_many)

    async def count(self, **filters: typing.Any) -> int:
        """Count models matching the given filters."""

        def _count() -> int:
            query = self._select(filters)
            return query.count()

        return await self._run_sync(_count)

    async def exists(self, **filters: typing.Any) -> bool:
        """Check if any model exists matching the given filters."""

        def _exists() -> bool:
            query = self._select(filters)
            return query.exists()

        return await self._run_sync(_exists)

    async def create(self, **data: typing.Any) -> Model:
        """Create a new model instance."""

        def _create() -> Model:
            return self.model_type.create(**data)

        return await self._run_sync(_create)

    async def update_obj(self, obj: Model, **data: typing.Any) -> Model:
        """Update an existing model instance."""

        def _update() -> Model:
            for key, value in data.items():
                setattr(obj, key, value)
            obj.save()
            return obj

        return await self._run_sync(_update)

    async def claim(self, obj: Model, field: str, value: typing.Any) -> bool:
        """Set `field` if it is still NULL; see `ClaimingRepositoryProtocol.claim`."""

        def _claim() -> int:
            column = getattr(self.model_type, field)
            primary_key = self.model_type._meta.primary_key
            update = self.model_type.update({column: value}).where(
                primary_key == obj.get_id(), column.is_null()
            )
            # The number of rows, which Peewee's stubs don't say.
            return typing.cast("int", update.execute())

        if await self._run_sync(_claim) == 0:
            return False
        setattr(obj, field, value)
        return True

    async def swap(
        self, obj: Model, field: str, expected: typing.Any, value: typing.Any
    ) -> bool:
        """Set `field` if it still holds `expected`; see
        `ClaimingRepositoryProtocol.swap`."""

        def _swap() -> int:
            column = getattr(self.model_type, field)
            primary_key = self.model_type._meta.primary_key
            update = self.model_type.update({column: value}).where(
                primary_key == obj.get_id(), column == expected
            )
            return typing.cast("int", update.execute())

        if await self._run_sync(_swap) == 0:
            return False
        setattr(obj, field, value)
        return True

    async def advance(self, obj: Model, field: str, value: typing.Any) -> bool:
        """Set `field` if NULL or lower, in one conditional update; whether
        this call did (the TOTP and WebAuthn factors' `advance`)."""

        def _advance() -> int:
            column = getattr(self.model_type, field)
            primary_key = self.model_type._meta.primary_key
            update = self.model_type.update({column: value}).where(
                primary_key == obj.get_id(), column.is_null() | (column < value)
            )
            return typing.cast("int", update.execute())

        if await self._run_sync(_advance) == 0:
            return False
        setattr(obj, field, value)
        return True

    async def delete(self, obj: Model) -> None:
        """Delete a model instance."""

        def _delete() -> int:
            return obj.delete_instance()

        if await self._run_sync(_delete) == 0:
            raise DoesNotExist


# Type-check that PeeweeRepository implements the protocol
def _check_protocol_compliance() -> None:
    """Static check that PeeweeRepository implements RepositoryProtocol."""
    repo: RepositoryProtocol[peewee.Model] = PeeweeRepository(
        peewee.SqliteDatabase(":memory:")
    )
    _ = repo  # Avoid unused variable warning
