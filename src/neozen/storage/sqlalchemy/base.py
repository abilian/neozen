"""SQLAlchemy declarative base for NeoZen models using Advanced-Alchemy."""

from __future__ import annotations

from advanced_alchemy.base import CommonTableAttributes
from sqlalchemy import MetaData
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


__all__ = ["Base", "neozen_registry"]
