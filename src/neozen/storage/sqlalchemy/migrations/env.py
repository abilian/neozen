"""Alembic environment for NeoZen.

Runs on `prepare_schema`'s connection, or takes the database URL from
`upgrade_schema(url)`, or else from `NEOZEN_DATABASE_URL` (with the
NEOZEN_DATABASE_URL_FILE secret-mount variant), then runs migrations in either offline (SQL emit) or online
(live engine) mode. NeoZen's revision goes in its own version table,
`neozen_alembic_version`, so a host's Alembic chain can share the
database.

Sync engine is used here on purpose: Alembic's online runner expects
a sync Connection. The application uses async engines at runtime —
this is the only place we use the sync API, and only briefly during
schema changes.
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import Connection, engine_from_config, pool

# The schema module imports every model, so Base.metadata is NeoZen's
# whole schema.
from neozen.config.runtime import database_url, env_or_file
from neozen.storage.sqlalchemy.base import Base
from neozen.storage.sqlalchemy.schema import (
    VERSION_TABLE,
    adopt_legacy_version_table,
    unreadable_name_index,
)

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _get_url() -> str:
    """Resolve the database URL from the caller, env, file, or alembic.ini."""
    # 0. upgrade_schema(url)
    if url := config.attributes.get("url"):
        return _to_sync_url(url)
    # 1. The environment
    if env_url := env_or_file(os.environ, "NEOZEN_DATABASE_URL"):
        return _to_sync_url(env_url)
    # 2. alembic.ini sqlalchemy.url (usually empty)
    if ini_url := config.get_main_option("sqlalchemy.url"):
        return _to_sync_url(ini_url)
    # 3. neozen.toml or the default, as for `neozen serve` and the CLI
    return _to_sync_url(database_url())


def _to_sync_url(url: str) -> str:
    """Map an async-driver URL to its sync equivalent for Alembic.

    Alembic's online runner uses a sync engine. NeoZen normally runs
    on async drivers (`sqlite+aiosqlite`, `postgresql+asyncpg`, …).
    We translate to the sync driver names here so operators don't
    have to maintain a separate URL just for migrations.
    """
    mapping = {
        "sqlite+aiosqlite": "sqlite",
        "postgresql+asyncpg": "postgresql+psycopg",
        "postgresql+psycopg_async": "postgresql+psycopg",
        "mysql+aiomysql": "mysql+pymysql",
    }
    for async_prefix, sync_prefix in mapping.items():
        if url.startswith(async_prefix + "://"):
            return sync_prefix + url[len(async_prefix) :]
    return url


def run_migrations_offline() -> None:
    """Generate SQL without connecting to a database."""
    url = _get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        version_table=VERSION_TABLE,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations against a live database connection."""
    if (connection := config.attributes.get("connection")) is not None:
        _migrate(connection)  # prepare_schema's, in its transaction
        return
    cfg_section = config.get_section(config.config_ini_section, {}) or {}
    cfg_section["sqlalchemy.url"] = _get_url()

    connectable = engine_from_config(
        cfg_section,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        with connection.begin():
            adopt_legacy_version_table(connection)
        _migrate(connection)


def _migrate(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        version_table=VERSION_TABLE,
    )
    with context.begin_transaction(), unreadable_name_index():
        context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
