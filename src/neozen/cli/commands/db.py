"""`neozen db`: NeoZen's database schema."""

from __future__ import annotations

import argparse

from sqlalchemy import make_url
from sqlalchemy.exc import OperationalError

from neozen.config.runtime import database_url
from neozen.storage.sqlalchemy.schema import upgrade_schema


def upgrade(args: argparse.Namespace) -> int:
    """Run NeoZen's migrations on `--database`, else the configured one.

    It names the database first: without `--database`, the environment,
    `neozen.toml` or the default (`data/neozen.db`) decides which.
    """
    url = args.database or database_url()
    shown = make_url(url).render_as_string(hide_password=True)
    print(f"Migrating NeoZen's tables in {shown}")
    try:
        upgrade_schema(url)
    except OperationalError as error:
        msg = f"{shown}: {error.orig}. Pass --database, or set NEOZEN_DATABASE_URL."
        raise RuntimeError(msg) from error
    return 0
