"""NeoZen's database schema: create it, check it, or migrate it."""

from __future__ import annotations

import contextlib
import warnings
from pathlib import Path
from typing import TYPE_CHECKING

from alembic import command
from alembic.config import Config
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext, MigrationStep
from alembic.script import ScriptDirectory
from sqlalchemy import (
    Column,
    MetaData,
    PrimaryKeyConstraint,
    String,
    Table,
    inspect,
    select,
    update,
)

# Every model module, so Base.metadata holds NeoZen's whole schema.
from neozen.storage.sqlalchemy import (  # ruff: ignore[unused-import]  side-effect: register models
    models,
    oauth_models,
    security_models,
)
from neozen.storage.sqlalchemy.base import Base

if TYPE_CHECKING:
    from collections.abc import Generator, Mapping

    from sqlalchemy import Connection
    from sqlalchemy.ext.asyncio import AsyncEngine

MIGRATIONS = Path(__file__).parent / "migrations"


@contextlib.contextmanager
def unreadable_name_index() -> Generator[None]:
    """Without the warning that SQLite's reflection can't read
    `uq_groups_name`, an index on expressions, at each look at `groups`:
    the migrations that look there look for other indexes. A host's own
    such indexes still warn."""
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            r"Skipped unsupported reflection of expression-based index uq_groups_name$",
        )
        yield


# The Alembic revision the models describe. A test keeps it equal to the
# head of `migrations/versions/`.
SCHEMA_REVISION = "0_16_role_includes"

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


def upgrade_schema(url: str | None = None) -> None:
    """Run NeoZen's migrations up to this version, on the database at `url`.

    Without `url`, the database is `NEOZEN_DATABASE_URL_FILE`'s, else
    `NEOZEN_DATABASE_URL`'s. A host application calls it before its own
    migrations, in its deploy step, not from its Alembic `env.py`: Alembic
    can't run inside itself. `neozen db upgrade` does the same from the
    command line. It blocks, as Alembic does; an async URL works, Alembic
    gets the sync driver.
    """
    command.upgrade(_alembic_config(url=url), "head")


def run_neozen_migrations(connection: Connection) -> None:
    """Run NeoZen's migrations on `connection`, from a host's Alembic `env.py`.

    So the host's `alembic upgrade head` migrates NeoZen's tables first,
    then its own, on the database it already knows. Call it once the
    connection is open, before `context.run_migrations()`; inside
    `context.begin_transaction()`, both run in one transaction where the
    database allows it. NeoZen's revision stays in its own version table.

    It runs NeoZen's migration scripts directly, not through a second
    Alembic environment: `upgrade_schema` can't run inside `env.py`, as
    leaving its environment removes the host's `context`.
    """
    script = ScriptDirectory(str(MIGRATIONS))

    def upgrade(
        current: str | tuple[str, ...], _: MigrationContext
    ) -> list[MigrationStep]:
        revisions = script.iterate_revisions("head", current, implicit_base=True)
        return [
            MigrationStep.upgrade_from_script(script.revision_map, revision)
            for revision in reversed(list(revisions))
        ]

    # Commit here unless the caller has a transaction open.
    started = (
        contextlib.nullcontext() if connection.in_transaction() else connection.begin()
    )
    with started:
        adopt_legacy_version_table(connection)
        context = MigrationContext.configure(
            connection, opts={"version_table": VERSION_TABLE, "fn": upgrade}
        )
        with Operations.context(context), unreadable_name_index():
            context.run_migrations()


def _alembic_config(**attributes: object) -> Config:
    """Alembic's configuration for NeoZen's chain; `env.py` reads `attributes`."""
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS))
    config.attributes.update(attributes)
    return config


async def prepare_schema(engine: AsyncEngine) -> None:
    """Make the database ready for this version of NeoZen.

    A new database is created from the models and stamped with
    `SCHEMA_REVISION`, so `upgrade_schema` works on it later. One
    created before the stamp existed is migrated from the baseline: each
    migration adds only what is missing. One stamped with another
    revision is refused: run the migrations first.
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
    if inspect(conn).has_table("subjects"):
        # `create_all` would add the missing tables, not the missing columns.
        command.upgrade(_alembic_config(connection=conn), "head")
        return
    Base.metadata.create_all(conn)
    _VERSION.create(conn, checkfirst=True)
    conn.execute(_VERSION.insert().values(version_num=SCHEMA_REVISION))


def lowercase_emails(conn: Connection) -> None:
    """Lowercase subjects' emails as the `Email` column type does.

    In Python, so every database folds the same letters as lookups do.
    If two subjects' emails differ only by case, it stops and names them.
    """
    subjects = Base.metadata.tables["subjects"]
    rows = conn.execute(select(subjects.c.id, subjects.c.email)).all()
    seen: dict[str, int] = {}
    for _, email in rows:
        seen[email.lower()] = seen.get(email.lower(), 0) + 1
    if clashing := sorted(email for email, count in seen.items() if count > 1):
        msg = (
            "Subjects whose emails differ only by case: "
            f"{', '.join(clashing)}. Merge or rename them, then upgrade again."
        )
        raise RuntimeError(msg)
    for subject_id, email in rows:
        if email != email.lower():
            conn.execute(
                update(subjects)
                .where(subjects.c.id == subject_id)
                .values(email=email.lower())
            )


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

    Only a database with NeoZen's tables, whose `alembic_version` holds a
    revision of NeoZen's chain, is adopted: that row moves, and the table
    is dropped once empty. Any other revision is a host's and stays.
    """
    tables = set(inspect(conn).get_table_names())
    if (
        VERSION_TABLE in tables
        or _LEGACY_VERSION_TABLE not in tables
        or "subjects" not in tables  # tables an older NeoZen made
    ):
        return
    heads = MigrationContext.configure(conn).get_current_heads()
    chain = {
        script.revision for script in ScriptDirectory(str(MIGRATIONS)).walk_revisions()
    }
    ours = [head for head in heads if head in chain]
    if len(ours) != 1:
        return
    _VERSION.create(conn)
    conn.execute(_VERSION.insert().values(version_num=ours[0]))
    legacy = Table(_LEGACY_VERSION_TABLE, MetaData(), Column("version_num", String))
    conn.execute(legacy.delete().where(legacy.c.version_num == ours[0]))
    if len(heads) == 1:
        legacy.drop(conn)


__all__ = [
    "MIGRATIONS",
    "SCHEMA_REVISION",
    "VERSION_TABLE",
    "SchemaOutOfDateError",
    "adopt_legacy_version_table",
    "current_revision",
    "exclude_neozen_tables",
    "lowercase_emails",
    "prepare_schema",
    "run_neozen_migrations",
    "upgrade_schema",
]
