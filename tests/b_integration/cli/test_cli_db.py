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


def test_a_command_stamps_the_database_it_creates(
    database: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """So that `neozen db upgrade` migrates it later."""
    assert main(["subject", "list"]) == 0

    with create_engine(f"sqlite:///{database}").connect() as conn:
        assert current_revision(conn) == SCHEMA_REVISION


def test_a_command_refuses_a_database_left_behind(
    database: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["subject", "list"])
    with create_engine(f"sqlite:///{database}").begin() as conn:
        conn.exec_driver_sql(
            "UPDATE neozen_alembic_version SET version_num = '0_9_oauth_schema'"
        )
    capsys.readouterr()

    assert main(["subject", "list"]) == 1
    assert "neozen db upgrade" in capsys.readouterr().err
