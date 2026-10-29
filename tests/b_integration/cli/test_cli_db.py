"""`neozen db upgrade`."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine

from neozen.cli.main import main
from neozen.storage.sqlalchemy.schema import SCHEMA_REVISION, current_revision


def test_db_upgrade_migrates_the_given_database(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'neozen.db'}"

    assert main(["db", "upgrade", "--database", url]) == 0

    with create_engine(url).connect() as conn:
        assert current_revision(conn) == SCHEMA_REVISION
