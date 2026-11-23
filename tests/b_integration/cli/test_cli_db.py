"""`neozen db upgrade` and `neozen db purge`."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.cli.database import in_session
from neozen.cli.main import main
from neozen.storage.sqlalchemy.models import Session, Subject
from neozen.storage.sqlalchemy.schema import SCHEMA_REVISION, current_revision


def test_db_upgrade_migrates_the_given_database(sync_db_url: str) -> None:
    assert main(["db", "upgrade", "--database", sync_db_url]) == 0

    with create_engine(sync_db_url).connect() as conn:
        assert current_revision(conn) == SCHEMA_REVISION


def test_db_upgrade_reads_the_url_from_a_secret_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, db_url: str, sync_db_url: str
) -> None:
    """The Docker setup: the URL in a mounted file, an async driver."""
    secret = tmp_path / "database_url"
    secret.write_text(f"{db_url}\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NEOZEN_DATABASE_URL", raising=False)
    monkeypatch.setenv("NEOZEN_DATABASE_URL_FILE", str(secret))

    assert main(["db", "upgrade"]) == 0

    with create_engine(sync_db_url).connect() as conn:
        assert current_revision(conn) == SCHEMA_REVISION
    assert not (tmp_path / "data").exists()  # not the default database


def test_a_command_stamps_the_database_it_creates(
    sync_db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """So that `neozen db upgrade` migrates it later."""
    assert main(["subject", "list"]) == 0

    with create_engine(sync_db_url).connect() as conn:
        assert current_revision(conn) == SCHEMA_REVISION


def test_a_command_refuses_a_database_left_behind(
    sync_db_url: str, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["subject", "list"])
    with create_engine(sync_db_url).begin() as conn:
        conn.exec_driver_sql(
            "UPDATE neozen_alembic_version SET version_num = '0_9_oauth_schema'"
        )
    capsys.readouterr()

    assert main(["subject", "list"]) == 1
    assert "neozen db upgrade" in capsys.readouterr().err


def test_db_upgrade_names_the_database_it_cannot_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The default database is relative: elsewhere its directory is missing."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("NEOZEN_DATABASE_URL", raising=False)
    monkeypatch.delenv("NEOZEN_DATABASE_URL_FILE", raising=False)

    assert main(["db", "upgrade"]) == 1

    err = capsys.readouterr().err
    assert "data/neozen.db" in err
    assert "NEOZEN_DATABASE_URL" in err


def test_db_purge_deletes_what_expired_long_enough_ago(
    capsys: pytest.CaptureFixture[str],
) -> None:
    now = datetime.now(UTC)

    async def add(session: AsyncSession) -> None:
        session.add(Subject(id="s", email="s@example.com"))
        await session.flush()
        for name, days_ago in (("old", 30), ("recent", 1)):
            expired = now - timedelta(days=days_ago)
            session.add(
                Session(
                    token_hash=name,
                    subject_id="s",
                    created_at=expired - timedelta(days=1),
                    last_activity_at=expired,
                    expires_at=expired,
                )
            )

    async def left(session: AsyncSession) -> set[str]:
        return set(await session.scalars(select(Session.token_hash)))

    in_session(add)
    capsys.readouterr()

    assert main(["db", "purge"]) == 0  # default: expired over 7 days ago
    assert "sessions: 1 deleted" in capsys.readouterr().out
    assert in_session(left) == {"recent"}
    assert main(["db", "purge", "--older-than", "1h"]) == 0
    assert in_session(left) == set()


def test_db_purge_refuses_a_bad_duration(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_:
        main(["db", "purge", "--older-than", "soon"])

    assert exit_.value.code == 2
    assert "Invalid duration format" in capsys.readouterr().err
