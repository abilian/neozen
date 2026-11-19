"""NeoZen's migrations in a database a host application migrates too.

NeoZen keeps its revision in `neozen_alembic_version`, so the host's
own Alembic chain, in `alembic_version`, can share the database, and
`exclude_neozen_tables` keeps NeoZen's tables out of the host's
autogenerate. `run_neozen_migrations` lets the host's own `env.py` run
NeoZen's migrations first.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import anyio
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext
from sqlalchemy import (
    Column,
    Engine,
    ForeignKey,
    MetaData,
    String,
    Table,
    create_engine,
    inspect as inspect_db,
    text,
)
from sqlalchemy.pool import NullPool

from neozen.storage.sqlalchemy.base import create_engine as neozen_engine
from neozen.storage.sqlalchemy.models import Subject
from neozen.storage.sqlalchemy.schema import (
    SCHEMA_REVISION,
    VERSION_TABLE,
    current_revision,
    exclude_neozen_tables,
    prepare_schema,
    upgrade_schema,
)

HOST_METADATA = MetaData()
USERS = Table(
    "users",
    HOST_METADATA,
    Column("id", String(36), primary_key=True),
    Column(
        "subject_id",
        String(64),
        ForeignKey(Subject.id, ondelete="CASCADE"),
        unique=True,
        nullable=False,
    ),
)


@pytest.fixture
def db(sync_db_url: str, monkeypatch: pytest.MonkeyPatch) -> str:
    """An empty database, with no NEOZEN_DATABASE_URL: the caller's is used."""
    monkeypatch.delenv("NEOZEN_DATABASE_URL", raising=False)
    monkeypatch.delenv("NEOZEN_DATABASE_URL_FILE", raising=False)
    return sync_db_url


def _engine(url: str) -> Engine:
    """No pool: the server's next test drops every table."""
    return create_engine(url, poolclass=NullPool)


def _stamp_host(url: str, revision: str) -> None:
    """What the host's own `alembic upgrade head` leaves behind."""
    with _engine(url).begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE IF NOT EXISTS alembic_version "
            "(version_num VARCHAR(32) NOT NULL PRIMARY KEY)"
        )
        conn.exec_driver_sql("DELETE FROM alembic_version")
        conn.execute(
            text("INSERT INTO alembic_version VALUES (:revision)"),
            {"revision": revision},
        )


def _host_revision(url: str) -> str | None:
    with _engine(url).connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def _neozen_revision(url: str) -> str | None:
    with _engine(url).connect() as conn:
        return current_revision(conn)


def test_upgrade_schema_takes_an_async_url(db: str, db_url: str) -> None:
    upgrade_schema(db_url)

    assert _neozen_revision(db) == SCHEMA_REVISION
    assert "subjects" in inspect_db(_engine(db)).get_table_names()


def test_host_and_neozen_chains_keep_their_own_revisions(db: str) -> None:
    upgrade_schema(db)
    with _engine(db).begin() as conn:
        HOST_METADATA.create_all(conn)
    _stamp_host(db, "host_0001")

    upgrade_schema(db)  # a NeoZen upgrade leaves the host's revision alone

    assert _neozen_revision(db) == SCHEMA_REVISION
    assert _host_revision(db) == "host_0001"


def test_host_autogenerate_sees_only_its_own_tables(db: str) -> None:
    upgrade_schema(db)
    with _engine(db).begin() as conn:
        HOST_METADATA.create_all(conn)

    with _engine(db).connect() as conn:
        context = MigrationContext.configure(
            conn,
            opts={
                "include_name": exclude_neozen_tables,
                "target_metadata": HOST_METADATA,
            },
        )
        assert compare_metadata(context, HOST_METADATA) == []


# What NeoZen added to its tables after 0.9.0.
_COLUMNS_SINCE_0_9 = {
    "subjects": ["totp_last_counter"],
    "oauth_clients": ["require_pkce", "backchannel_logout_uri"],
    "oauth_authorization_codes": ["used_at"],
}


def _neozen_0_9_tables(url: str) -> None:
    """NeoZen 0.9.0's tables, unstamped, as its admin console made them."""
    upgrade_schema(url)
    with _engine(url).begin() as conn:
        operations = Operations(MigrationContext.configure(conn))
        for table, columns in _COLUMNS_SINCE_0_9.items():
            with operations.batch_alter_table(table) as batch:
                for column in columns:
                    batch.drop_column(column)
        conn.exec_driver_sql("DROP TABLE rate_limit_locks")
        conn.exec_driver_sql("DROP TABLE neozen_alembic_version")


def _neozen_0_9_database(url: str) -> None:
    """A database migrated by NeoZen 0.9.0: its stamp in `alembic_version`."""
    _neozen_0_9_tables(url)
    _stamp_host(url, "0_9_oauth_schema")


def _columns(url: str, table: str) -> set[str]:
    return {column["name"] for column in inspect_db(_engine(url)).get_columns(table)}


def test_upgrade_adopts_a_0_9_stamp(db: str) -> None:
    _neozen_0_9_database(db)
    with _engine(db).begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO subjects (id, email, is_active, is_verified, "
            "totp_enabled, created_at, updated_at) VALUES "
            "('s1', 'Alice@Example.com', TRUE, FALSE, FALSE, '2026-01-01', '2026-01-01')"
        )

    upgrade_schema(db)

    assert _neozen_revision(db) == SCHEMA_REVISION
    assert "alembic_version" not in inspect_db(_engine(db)).get_table_names()
    with _engine(db).connect() as conn:  # the later migrations ran
        email = conn.exec_driver_sql("SELECT email FROM subjects").scalar()
    assert email == "alice@example.com"


def test_prepare_schema_reads_a_0_9_stamp(db: str, db_url: str) -> None:
    """A 0.9 database behind this NeoZen is refused, not taken for a new one."""
    _neozen_0_9_database(db)

    with pytest.raises(RuntimeError, match="'0_9_oauth_schema'"):
        anyio.run(
            prepare_schema,
            neozen_engine(db_url, poolclass=NullPool),
        )

    if _engine(db).dialect.name == "mysql":
        # MariaDB commits DDL as it goes: the stamp has moved, not gone.
        assert _neozen_revision(db) == "0_9_oauth_schema"
    else:
        assert _host_revision(db) == "0_9_oauth_schema"  # left as it was


def test_a_hosts_alembic_version_is_not_adopted(db: str) -> None:
    _stamp_host(db, "host_0001")

    upgrade_schema(db)

    assert _host_revision(db) == "host_0001"
    assert _neozen_revision(db) == SCHEMA_REVISION


def test_a_host_revision_named_like_neozens_is_not_adopted(db: str) -> None:
    """A host's own `1_0_baseline`, in a database without NeoZen's tables."""
    _stamp_host(db, "1_0_baseline")

    upgrade_schema(db)

    assert _host_revision(db) == "1_0_baseline"
    assert _neozen_revision(db) == SCHEMA_REVISION


def test_a_shared_0_9_version_table_keeps_the_hosts_head(db: str) -> None:
    """0.9 NeoZen and a host chain both stamped `alembic_version`."""
    _neozen_0_9_database(db)
    with _engine(db).begin() as conn:
        conn.exec_driver_sql("INSERT INTO alembic_version VALUES ('host_0001')")

    upgrade_schema(db)

    assert _neozen_revision(db) == SCHEMA_REVISION
    assert _host_revision(db) == "host_0001"


def test_upgrade_folds_case_as_lookups_do(db: str) -> None:
    """Non-ASCII capitals too, which SQLite's `lower()` leaves alone."""
    _neozen_0_9_database(db)
    with _engine(db).begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO subjects (id, email, is_active, is_verified, "
            "totp_enabled, created_at, updated_at) VALUES "
            "('s1', 'Élise@Example.com', TRUE, FALSE, FALSE, '2026-01-01', '2026-01-01')"
        )

    upgrade_schema(db)

    with _engine(db).connect() as conn:
        email = conn.exec_driver_sql("SELECT email FROM subjects").scalar()
    assert email == "élise@example.com"


def test_prepare_schema_lowercases_an_unstamped_database(db: str, db_url: str) -> None:
    """Tables made by `create_all` before NeoZen stamped its revision."""
    _neozen_0_9_tables(db)
    with _engine(db).begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO subjects (id, email, is_active, is_verified, "
            "totp_enabled, created_at, updated_at) VALUES "
            "('s1', 'Eve@X.org', TRUE, FALSE, FALSE, '2026-01-01', '2026-01-01')"
        )

    anyio.run(prepare_schema, neozen_engine(db_url, poolclass=NullPool))

    with _engine(db).connect() as conn:
        email = conn.exec_driver_sql("SELECT email FROM subjects").scalar()
    assert email == "eve@x.org"
    assert _neozen_revision(db) == SCHEMA_REVISION


def test_prepare_schema_adds_what_an_unstamped_database_lacks(
    db: str, db_url: str
) -> None:
    """`create_all` adds tables, not columns: the migrations add those."""
    _neozen_0_9_tables(db)

    anyio.run(prepare_schema, neozen_engine(db_url, poolclass=NullPool))

    assert _neozen_revision(db) == SCHEMA_REVISION
    for table, columns in _COLUMNS_SINCE_0_9.items():
        assert set(columns) <= _columns(db, table)
    assert "rate_limit_locks" in inspect_db(_engine(db)).get_table_names()


def test_upgrade_adopts_a_0_9_stamp_without_the_later_tables(db: str) -> None:
    _neozen_0_9_database(db)

    upgrade_schema(db)

    assert "alembic_version" not in inspect_db(_engine(db)).get_table_names()
    assert "used_at" in _columns(db, "oauth_authorization_codes")


# What a host writes: NeoZen's tables first, then its own, in one
# transaction, with its own revision in `alembic_version`.
ENV_PY = """
from alembic import context
from sqlalchemy import create_engine
from sqlalchemy.pool import NullPool

from neozen.storage.sqlalchemy.schema import run_neozen_migrations

engine = create_engine(context.config.get_main_option("sqlalchemy.url"), poolclass=NullPool)
with engine.connect() as connection:
    context.configure(connection=connection)
    with context.begin_transaction():
        run_neozen_migrations(connection)
        context.run_migrations()
"""

# Its first migration refers to NeoZen's `subjects`, so it needs them.
ACCOUNTS = """
import sqlalchemy as sa
from alembic import op

revision = "host_1"
down_revision = None


def upgrade():
    op.create_table(
        "accounts",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("subject_id", sa.String(36), sa.ForeignKey("subjects.id")),
    )
"""


@pytest.fixture
def host(tmp_path: Path, db: str) -> Config:
    """A host's Alembic chain, on the test database."""
    (tmp_path / "versions").mkdir()
    (tmp_path / "env.py").write_text(textwrap.dedent(ENV_PY))
    (tmp_path / "versions" / "host_1.py").write_text(textwrap.dedent(ACCOUNTS))
    config = Config()
    config.set_main_option("script_location", str(tmp_path))
    config.set_main_option("sqlalchemy.url", db)
    return config


def test_the_hosts_upgrade_runs_neozens_first(host: Config, db: str) -> None:
    command.upgrade(host, "head")
    command.upgrade(host, "head")  # and again, with nothing left to do

    tables = set(inspect_db(_engine(db)).get_table_names())
    assert {"subjects", "accounts", VERSION_TABLE} <= tables
    assert _neozen_revision(db) == SCHEMA_REVISION
    assert _host_revision(db) == "host_1"


def test_the_hosts_upgrade_adopts_a_0_9_stamp(host: Config, db: str) -> None:
    """NeoZen 0.9's revision, in the host's `alembic_version`, moves out first."""
    _neozen_0_9_database(db)

    command.upgrade(host, "head")

    assert _neozen_revision(db) == SCHEMA_REVISION
    assert _host_revision(db) == "host_1"
    assert "used_at" in _columns(db, "oauth_authorization_codes")
