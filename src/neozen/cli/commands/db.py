"""`neozen db`: NeoZen's database schema."""

from __future__ import annotations

import argparse

from neozen.storage.sqlalchemy.schema import upgrade_schema


def upgrade(args: argparse.Namespace) -> int:
    """Run NeoZen's migrations on `--database`, else the environment's."""
    upgrade_schema(args.database)
    return 0
