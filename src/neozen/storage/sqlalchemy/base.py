"""SQLAlchemy declarative base for NeoZen models using Advanced-Alchemy."""

from __future__ import annotations

import typing

from advanced_alchemy.base import CommonTableAttributes
from sqlalchemy import MetaData, event
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from sqlalchemy.orm import DeclarativeBase, registry

# NeoZen's own registry and MetaData. Advanced Alchemy's global
# `orm_registry` is shared by every host model built on its bases, so
# registering NeoZen's tables there would add them to the host's
# `create_all` and Alembic autogenerate.
neozen_registry = registry(metadata=MetaData())


class Base(CommonTableAttributes, DeclarativeBase):
    """SQLAlchemy declarative base for NeoZen models.

    Uses Advanced-Alchemy's CommonTableAttributes for automatic table
    naming, on NeoZen's own registry (`Base.metadata` holds only NeoZen
    tables, and only those whose modules were imported).
    """

    registry = neozen_registry


def _enable_sqlite_foreign_keys(connection: typing.Any, _: typing.Any) -> None:
    cursor = connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def create_engine(url: str, **options: typing.Any) -> AsyncEngine:
    """An engine for NeoZen's own tables.

    SQLite ignores foreign keys unless asked on each connection. Without
    them, deleting a subject leaves its sessions and tokens behind.
    """
    engine = create_async_engine(url, **options)
    if engine.dialect.name == "sqlite":
        event.listen(engine.sync_engine, "connect", _enable_sqlite_foreign_keys)
    return engine


__all__ = ["Base", "create_engine", "neozen_registry"]
