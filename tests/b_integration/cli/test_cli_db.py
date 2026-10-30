"""`neozen db upgrade`."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy import create_engine

from neozen.cli.main import main
from neozen.storage.sqlalchemy.schema import SCHEMA_REVISION, current_revision


def test_db_upgrade_migrates_the_given_database(tmp_path: Path) -> None:
    url = f"sqlite:///{tmp_path / 'neozen.db'}"

    assert main(["db", "upgrade", "--database", url]) == 0

    with create_engine(url).connect() as conn:
        assert current_revision(conn) == SCHEMA_REVISION


def test_db_upgrade_reads_the_url_from_a_secret_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Docker setup: the URL in a mounted file, an async driver."""
    db = tmp_path / "neozen.db"
    secret = tmp_path / "database_url"
    secret.write_text(f"sqlite+aiosqlite:///{db}\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NEOZEN_DATABASE_URL", raising=False)
    monkeypatch.setenv("NEOZEN_DATABASE_URL_FILE", str(secret))

    assert main(["db", "upgrade"]) == 0

    with create_engine(f"sqlite:///{db}").connect() as conn:
        assert current_revision(conn) == SCHEMA_REVISION
    assert not (tmp_path / "data").exists()  # not the default database
