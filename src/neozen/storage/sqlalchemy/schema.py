"""NeoZen's database schema: create it, check it, or migrate it."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Column, MetaData, PrimaryKeyConstraint, String, Table, inspect

# Every model module, so Base.metadata holds NeoZen's whole schema.
from neozen.storage.sqlalchemy import (  # noqa: F401  side-effect: register models
    models,
    oauth_models,
    security_models,
)
from neozen.storage.sqlalchemy.base import Base

if TYPE_CHECKING:
    from collections.abc import Mapping

    from sqlalchemy import Connection
    from sqlalchemy.ext.asyncio import AsyncEngine

MIGRATIONS = Path(__file__).parent / "migrations"

# The Alembic revision the models describe. A test keeps it equal to the
# head of `migrations/versions/`.
SCHEMA_REVISION = "0_10_lowercase_emails"

# NeoZen's own Alembic version table, so that a host's Alembic chain,
# in `alembic_version`, and NeoZen's don't overwrite each other.
VERSION_TABLE = "neozen_alembic_version"
_LEGACY_VERSION_TABLE = "alembic_version"  # NeoZen 0.9's

_VERSION = Table(
    VERSION_TABLE,
    MetaData(),
    Column("version_num", String(32), nullable=False),
    PrimaryKeyConstraint("version_num", name=f"{VERSION_TABLE}_pkc"),
)


class SchemaOutOfDateError(RuntimeError):
    """The database was migrated to another revision than this NeoZen's."""


def upgrade_schema(url: str) -> None:
    """Run NeoZen's migrations up to this version, on the database at `url`.

    A host application calls it before its own migrations, in its deploy
    step: `neozen db upgrade` does the same from the command line. It
    blocks, as Alembic does; an async URL works, Alembic gets the sync
    driver.
    """
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    config.attributes["url"] = url
    command.upgrade(config, "head")


async def prepare_schema(engine: AsyncEngine) -> None:
    """Make the database ready for this version of NeoZen.

    A new database is created from the models and stamped with
    `SCHEMA_REVISION`, so `upgrade_schema` works on it later. One
    created before the stamp existed gets its missing tables, then the
    stamp. One stamped with another revision is refused: run the
    migrations first.
    """
    async with engine.begin() as conn:
        await conn.run_sync(_prepare)


def _prepare(conn: Connection) -> None:
    adopt_legacy_version_table(conn)
    current = current_revision(conn)
    if current == SCHEMA_REVISION:
        return
    if current is not None:
        msg = (
            f"The database schema is at revision {current!r}, this NeoZen "
            f"needs {SCHEMA_REVISION!r}: run `neozen db upgrade`."
        )
        raise SchemaOutOfDateError(msg)
    Base.metadata.create_all(conn)
    _VERSION.create(conn, checkfirst=True)
    conn.execute(_VERSION.insert().values(version_num=SCHEMA_REVISION))


def current_revision(conn: Connection) -> str | None:
    """NeoZen's revision in the database, None if it was never stamped."""
    context = MigrationContext.configure(conn, opts={"version_table": VERSION_TABLE})
    return context.get_current_revision()


def exclude_neozen_tables(
    name: str | None, type_: str, parent_names: Mapping[str, str | None]
) -> bool:
    """An Alembic `include_name` hook that hides NeoZen's tables from a host.

    In the host's `env.py`, `context.configure(..., include_name=
    exclude_neozen_tables)` keeps its autogenerate and drift checks to its
    own tables: NeoZen's, migrated by `upgrade_schema`, are not dropped.
    """
    return type_ != "table" or (
        name not in Base.metadata.tables and name != VERSION_TABLE
    )


def adopt_legacy_version_table(conn: Connection) -> None:
    """Move NeoZen 0.9's stamp from `alembic_version` to its own table.

    Only a revision of NeoZen's chain moves, and then `alembic_version`
    was NeoZen's and is dropped. Any other revision is a host's: it
    stays where it is.
    """
    tables = set(inspect(conn).get_table_names())
    if VERSION_TABLE in tables or _LEGACY_VERSION_TABLE not in tables:
        return
    legacy = MigrationContext.configure(conn).get_current_revision()
    scripts = ScriptDirectory(str(MIGRATIONS))
    if legacy not in {script.revision for script in scripts.walk_revisions()}:
        return
    _VERSION.create(conn)
    conn.execute(_VERSION.insert().values(version_num=legacy))
    Table(_LEGACY_VERSION_TABLE, MetaData()).drop(conn)


__all__ = [
    "MIGRATIONS",
    "SCHEMA_REVISION",
    "VERSION_TABLE",
    "SchemaOutOfDateError",
    "adopt_legacy_version_table",
    "current_revision",
    "exclude_neozen_tables",
    "prepare_schema",
    "upgrade_schema",
]
