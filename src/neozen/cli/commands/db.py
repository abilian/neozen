"""`neozen db`: NeoZen's database schema."""

from __future__ import annotations

import argparse

from neozen.cli.database import get_database_url
from neozen.storage.sqlalchemy.schema import upgrade_schema


def upgrade(args: argparse.Namespace) -> int:
    """Run NeoZen's migrations on `--database`, else `NEOZEN_DATABASE_URL`."""
    upgrade_schema(args.database or get_database_url())
    return 0
