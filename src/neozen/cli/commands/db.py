"""`neozen db`: NeoZen's database schema."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from sqlalchemy import make_url
from sqlalchemy.exc import OperationalError

from neozen.cli.database import in_session
from neozen.config.exceptions import ConfigError
from neozen.config.loader import parse_duration
from neozen.config.runtime import database_url
from neozen.storage.sqlalchemy.purge import purge_expired
from neozen.storage.sqlalchemy.schema import upgrade_schema

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession


def upgrade(args: argparse.Namespace) -> int:
    """Run NeoZen's migrations on `--database`, else the configured one.

    It names the database first: without `--database`, the environment,
    `neozen.toml` or the default (`data/neozen.db`) decides which. A SQLite
    file whose directory is missing is an error, not a new empty database:
    run from the wrong directory, it would migrate one nobody uses.
    """
    url = args.database or database_url()
    shown = make_url(url).render_as_string(hide_password=True)
    print(f"Migrating NeoZen's tables in {shown}")
    try:
        upgrade_schema(url)
    except OperationalError as error:
        msg = (
            f"{shown}: {error.orig}. Set NEOZEN_DATABASE_URL (or _FILE), or "
            "[database] url in neozen.toml; --database shows its password in "
            "the process list."
        )
        raise RuntimeError(msg) from error
    return 0


def duration(value: str) -> timedelta:
    """`--older-than`: 30m, 12h, 7d, 2w."""
    try:
        return parse_duration(value)
    except ConfigError as e:
        raise argparse.ArgumentTypeError(str(e)) from e


def purge(args: argparse.Namespace) -> int:
    """Delete the sessions, tokens and codes that expired `--older-than` ago."""
    before = datetime.now(UTC) - args.older_than

    async def run(session: AsyncSession) -> dict[str, int]:
        return await purge_expired(session, before)

    counts = in_session(run)  # committed before saying so
    for table, count in counts.items():
        if count:
            print(f"{table}: {count} deleted")
    print(f"{sum(counts.values())} expired rows deleted")
    return 0
