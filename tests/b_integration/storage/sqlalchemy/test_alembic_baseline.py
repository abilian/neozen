"""Tests for the Alembic 1.0 baseline migration.

The baseline delegates to ``Base.metadata.create_all``, so the schema
it produces should match what the application code declares. These
tests verify:

1. ``alembic upgrade head`` on an empty DB succeeds
2. The resulting tables match ``Base.metadata.create_all`` (modulo
   NeoZen's ``neozen_alembic_version`` bookkeeping table)
3. ``downgrade base`` cleanly removes everything except
   ``neozen_alembic_version``
4. Upgrade is idempotent (running it twice is a no-op)
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import anyio
import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from sqlalchemy import (
    Column,
    Connection,
    DateTime,
    Engine,
    Enum,
    Integer,
    MetaData,
    String,
    Table,
    Text,
    column,
    create_engine,
    event,
    func,
    inspect,
    select,
    table,
    text,
)
from sqlalchemy.engine.interfaces import ReflectedColumn
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.pool import NullPool

# Ensure all model modules are imported so Base.metadata sees every table
import neozen.storage.sqlalchemy  # ruff: ignore[unused-import]  side-effect: registers every table
from neozen.core.utils import ensure_utc
from neozen.storage.sqlalchemy.base import Base, create_engine as neozen_engine
from neozen.storage.sqlalchemy.schema import (
    MIGRATIONS,
    SCHEMA_REVISION,
    VERSION_TABLE,
    SchemaOutOfDateError,
    current_revision,
    prepare_schema,
    run_neozen_migrations,
    unreadable_name_index,
)

REPO_ROOT = Path(__file__).resolve().parents[4]
ALEMBIC_INI = REPO_ROOT / "alembic.ini"


@pytest.fixture
def alembic_db_url(
    db_url: str, sync_db_url: str, monkeypatch: pytest.MonkeyPatch
) -> str:
    """Point alembic at an empty database: SQLite, or the test server."""
    monkeypatch.setenv("NEOZEN_DATABASE_URL", db_url)
    return sync_db_url


def _engine(url: str) -> Engine:
    """No pool: the server's next test drops every table."""
    return create_engine(url, poolclass=NullPool)


@pytest.fixture
def alembic_cfg() -> Config:
    return Config(str(ALEMBIC_INI))


def _compare_type(
    context: MigrationContext, _: object, __: object, found: object, model: object
) -> bool | None:
    """SQLite keeps an enum as text, and doesn't hold it to its length: a value
    added later leaves the column as it was."""
    if context.dialect.name == "sqlite" and isinstance(model, Enum):
        return not isinstance(found, String)
    return None  # as Alembic does


def _added_in_place(difference: Any) -> bool:
    """A foreign key a migration wrote in its column, as SQLite needs.

    SQLAlchemy doesn't read its ON DELETE, and takes it for another.
    """
    return (
        difference[0] in {"add_fk", "remove_fk"}
        and difference[1].parent.name == "invitations"
        and difference[1].column_keys == ["organization_id"]
    )


# The last revision a downgrade gets past: 0.15's removals are one-way.
REVERSIBLE = "0_15_password_stamps"


class TestBaselineUpgrade:
    def test_upgrade_head_succeeds(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        command.upgrade(alembic_cfg, "head")
        engine = _engine(alembic_db_url)
        tables = set(inspect(engine).get_table_names())
        # alembic bookkeeping + at least the core tables
        assert VERSION_TABLE in tables
        assert "subjects" in tables
        assert "sessions" in tables

    def test_the_migrations_build_the_models_schema(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        """A model changed without a migration fails here."""
        command.upgrade(alembic_cfg, "head")

        with _engine(alembic_db_url).connect() as conn:
            context = MigrationContext.configure(
                conn,
                opts={
                    "compare_type": _compare_type,
                    "include_name": lambda name, *_: name != VERSION_TABLE,
                },
            )
            # Only PostgreSQL reads an index on expressions back, and MariaDB
            # has none: the comparison says it skips the indexes.
            skipped = (
                nullcontext()
                if conn.dialect.name == "postgresql"
                else pytest.warns(Warning, match="_held_once|uq_groups_name")
            )
            with skipped:
                differences = compare_metadata(context, Base.metadata)
            if conn.dialect.name == "sqlite":
                differences = [d for d in differences if not _added_in_place(d)]
            assert differences == []

    def test_upgrade_is_idempotent(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        command.upgrade(alembic_cfg, "head")
        # Running again should succeed without changes
        command.upgrade(alembic_cfg, "head")
        engine = _engine(alembic_db_url)
        assert "subjects" in set(inspect(engine).get_table_names())


class TestBaselineDowngrade:
    def test_downgrade_to_base_removes_application_tables(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        command.upgrade(alembic_cfg, REVERSIBLE)
        command.downgrade(alembic_cfg, "base")

        engine = _engine(alembic_db_url)
        tables = set(inspect(engine).get_table_names())
        # the version table stays (Alembic's bookkeeping)
        assert tables <= {VERSION_TABLE}

    def test_downgrade_then_upgrade_restores_schema(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        command.upgrade(alembic_cfg, REVERSIBLE)
        command.downgrade(alembic_cfg, "base")
        command.upgrade(alembic_cfg, REVERSIBLE)

        engine = _engine(alembic_db_url)
        tables = set(inspect(engine).get_table_names())
        assert "subjects" in tables
        assert VERSION_TABLE in tables

    def test_the_removals_of_0_15_refuse_their_downgrade(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        command.upgrade(alembic_cfg, "head")

        with pytest.raises(RuntimeError, match=r"one-way.*backup"):
            command.downgrade(alembic_cfg, REVERSIBLE)

        # With transactional DDL nothing steps down; without, the later
        # revisions do and the removals stay.
        with _engine(alembic_db_url).connect() as conn:
            transactional = MigrationContext.configure(conn).impl.transactional_ddl
        expected = SCHEMA_REVISION if transactional else "0_15_removals"
        assert _revision(alembic_db_url) == expected

    def test_a_bound_token_in_force_stops_the_downgrade_of_its_columns(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        """Without the columns, it would reach all its holder may."""
        command.upgrade(alembic_cfg, "head")
        with _engine(alembic_db_url).begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO subjects (id, email, is_active, is_verified,"
                    " totp_enabled, created_at, updated_at) VALUES ('ann',"
                    " 'ann@example.com', TRUE, FALSE, FALSE, '2026-12-03', '2026-12-03')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO api_tokens (id, subject_id, name, token_hash,"
                    " hint, scopes, created_at, scope_type, scope_id)"
                    " VALUES ('t', 'ann', 'ci', 'h', 'nzt_', '', '2026-12-03',"
                    " 'ORGANIZATION', 'a')"
                )
            )

        with pytest.raises(RuntimeError, match="revoke them"):
            command.downgrade(alembic_cfg, "0_16_role_includes")

        assert _revision(alembic_db_url) == SCHEMA_REVISION

    def test_the_downgrade_of_role_includes_keeps_the_assignments(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        """On SQLite, a table made again would take the rows referring to it
        along, where foreign keys are checked."""
        command.upgrade(alembic_cfg, "head")
        _add_subjects(alembic_db_url, "ann@example.com")
        engine = _checking_foreign_keys(alembic_db_url)
        with engine.begin() as conn:
            conn.execute(text(f"INSERT INTO roles {_ROWS['roles']}"))
            _assign(conn, id="a1")

        with engine.begin() as conn:
            alembic_cfg.attributes["connection"] = conn
            command.downgrade(alembic_cfg, "0_15_removals")

        with engine.connect() as conn:
            assert conn.scalar(text("SELECT count(*) FROM role_assignments")) == 1


class TestBaselineMetadata:
    def test_url_translation_async_to_sync(self) -> None:
        """env.py's _to_sync_url converts async drivers to sync."""
        # We import the function directly from the env module so the
        # behaviour is verified, not just exercised end-to-end.
        import importlib.util

        env_path = MIGRATIONS / "env.py"
        spec = importlib.util.spec_from_file_location("alembic_env_test", env_path)
        assert spec is not None
        # Skip module execution — we want to import the function only.
        # Read the source and exec just the helper.
        source = env_path.read_text(encoding="utf-8")
        # Extract the function block — keeps the test independent of
        # alembic.context import side effects.
        ns: dict = {}
        # Pick out the helper between its def line and the next def line
        start = source.index("def _to_sync_url")
        end = source.index("def run_migrations_offline", start)
        exec(source[start:end], ns)  # ruff: ignore[exec-builtin] — unit-extract helper
        f = ns["_to_sync_url"]

        assert f("sqlite+aiosqlite:///x.db") == "sqlite:///x.db"
        assert f("postgresql+asyncpg://u:p@h/db") == "postgresql+psycopg://u:p@h/db"
        assert f("postgresql://u:p@h/db") == "postgresql://u:p@h/db"


def _code_columns(url: str) -> dict[str, ReflectedColumn]:
    engine = _engine(url)
    return {
        c["name"]: c for c in inspect(engine).get_columns("oauth_authorization_codes")
    }


class TestOAuthSchemaRevision:
    def test_fresh_database_has_current_oauth_schema(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        command.upgrade(alembic_cfg, "head")
        tables = set(inspect(_engine(alembic_db_url)).get_table_names())
        assert {"oauth_clients", "oauth_authorization_codes"} <= tables
        columns = _code_columns(alembic_db_url)
        assert "nonce" in columns
        assert columns["code_challenge"]["nullable"]

    def test_older_database_is_brought_up_to_date(
        self, alembic_db_url: str, alembic_cfg: Config
    ) -> None:
        """OAuth tables made by create_all before 0.9, stamped at the baseline."""
        engine = _engine(alembic_db_url)
        codes = Base.metadata.tables["oauth_authorization_codes"]
        Base.metadata.create_all(
            engine, tables=[t for t in Base.metadata.sorted_tables if t is not codes]
        )
        Table(
            "oauth_authorization_codes",
            MetaData(),
            Column("code", String(64), primary_key=True),
            Column("client_id", String(64)),
            Column("subject_id", String(128), nullable=False),
            Column("expires_at", DateTime(), nullable=False),
            Column("response_type", String(128), nullable=False),
            Column("redirect_uri", Text()),
            Column("scope", Text(), nullable=False),
            Column("code_challenge", String(128), nullable=False),
            Column("code_challenge_method", String(128), nullable=False),
        ).create(engine)
        command.stamp(alembic_cfg, "1_0_baseline")

        command.upgrade(alembic_cfg, "head")

        columns = _code_columns(alembic_db_url)
        assert "nonce" in columns
        assert columns["code_challenge"]["nullable"]
        assert columns["code_challenge_method"]["nullable"]


class TestPrepareSchema:
    """What an app does to the database when it starts."""

    def test_revision_is_the_migrations_head(self, alembic_cfg: Config) -> None:
        assert ScriptDirectory.from_config(alembic_cfg).get_current_head() == (
            SCHEMA_REVISION
        )

    def test_new_database_is_stamped_and_stays_upgradable(
        self, alembic_db_url: str, alembic_cfg: Config, db_url: str
    ) -> None:
        anyio.run(prepare_schema, _async_engine(db_url))

        command.upgrade(alembic_cfg, "head")  # a no-op, not a clash

        assert _revision(alembic_db_url) == SCHEMA_REVISION

    def test_database_at_an_older_revision_is_refused(
        self, alembic_db_url: str, alembic_cfg: Config, db_url: str
    ) -> None:
        command.upgrade(alembic_cfg, "1_0_baseline")

        with pytest.raises(SchemaOutOfDateError, match="neozen db upgrade"):
            anyio.run(prepare_schema, _async_engine(db_url))


def _async_engine(url: str) -> AsyncEngine:
    return neozen_engine(url, poolclass=NullPool)


def _checking_foreign_keys(url: str) -> Engine:
    """As NeoZen's own engines do on SQLite, and hosts' may."""
    engine = _engine(url)
    if engine.dialect.name == "sqlite":
        event.listen(
            engine,
            "connect",
            lambda connection, _: connection.execute("PRAGMA foreign_keys = ON"),
        )
    return engine


def _revision(url: str) -> str | None:
    with _engine(url).connect() as conn:
        return current_revision(conn)


def test_0_9_0_database_gets_the_rate_limit_locks_table(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    command.upgrade(alembic_cfg, "0_9_oauth_schema")
    with _engine(alembic_db_url).begin() as conn:
        conn.exec_driver_sql("DROP TABLE rate_limit_locks")  # as in 0.9.0

    command.upgrade(alembic_cfg, "head")

    assert "rate_limit_locks" in inspect(_engine(alembic_db_url)).get_table_names()


def _add_subjects(url: str, *emails: str) -> None:
    """Raw SQL: the `Email` column type would lowercase them."""
    with _engine(url).begin() as conn:
        for i, email in enumerate(emails):
            conn.execute(
                text(
                    "INSERT INTO subjects (id, email, is_active, is_verified, "
                    "totp_enabled, created_at, updated_at) VALUES (:id, :email, "
                    "TRUE, FALSE, FALSE, '2026-01-01', '2026-01-01')"
                ),
                {"id": f"s{i}", "email": email},
            )


def test_upgrade_lowercases_subject_emails(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    command.upgrade(alembic_cfg, "0_10_oauth_client_options")
    _add_subjects(alembic_db_url, "Alice@Example.com", "bob@example.com")

    command.upgrade(alembic_cfg, "head")

    with _engine(alembic_db_url).connect() as conn:
        emails = conn.exec_driver_sql("SELECT email FROM subjects").scalars()
        assert sorted(emails) == ["alice@example.com", "bob@example.com"]


def test_upgrade_stops_on_emails_differing_by_case(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    command.upgrade(alembic_cfg, "0_10_oauth_client_options")
    if _engine(alembic_db_url).dialect.name == "mysql":
        # Its collation ignores case: the unique index refuses the second.
        with pytest.raises(IntegrityError):
            _add_subjects(alembic_db_url, "Alice@example.com", "alice@example.com")
        return
    _add_subjects(alembic_db_url, "Alice@example.com", "alice@example.com")

    with pytest.raises(RuntimeError, match=r"alice@example\.com"):
        command.upgrade(alembic_cfg, "head")
    assert _revision(alembic_db_url) == "0_10_oauth_client_options"


@pytest.mark.parametrize(
    ("table", "column", "previous", "column_type"),
    [
        ("subjects", "totp_last_counter", "0_10_lowercase_emails", Integer),
        ("oauth_authorization_codes", "used_at", "0_10_oauth_timezones", DateTime),
    ],
)
def test_upgrade_adds_a_missing_column(
    alembic_db_url: str,
    alembic_cfg: Config,
    table: str,
    column: str,
    previous: str,
    column_type: type,
) -> None:
    """A database from before the column: the baseline would create it."""
    command.upgrade(alembic_cfg, REVERSIBLE)
    with _engine(alembic_db_url).begin() as conn:
        conn.exec_driver_sql(f"ALTER TABLE {table} DROP COLUMN {column}")
    command.stamp(alembic_cfg, previous)

    command.upgrade(alembic_cfg, REVERSIBLE)

    engine = _engine(alembic_db_url)
    added = {c["name"]: c for c in inspect(engine).get_columns(table)}[column]
    assert isinstance(added["type"], column_type)
    assert added["nullable"]
    if isinstance(added["type"], DateTime):
        # SQLite and MariaDB have one datetime type, without a time zone.
        assert added["type"].timezone == (engine.dialect.name == "postgresql")

    command.downgrade(alembic_cfg, previous)

    assert column not in {c["name"] for c in inspect(engine).get_columns(table)}


def _unique_constraints(url: str, table: str) -> set[str | None]:
    return {c["name"] for c in inspect(_engine(url)).get_unique_constraints(table)}


def _without_link_constraints(url: str, cfg: Config) -> None:
    """A database from before the constraints: the baseline would create them."""
    command.upgrade(cfg, "head")
    with _engine(url).begin() as conn:
        operations = Operations(MigrationContext.configure(conn))
        for table, name in [
            ("social_accounts", "uq_social_accounts_provider_user"),
            ("group_memberships", "uq_group_memberships_member"),
        ]:
            with unreadable_name_index(), operations.batch_alter_table(table) as batch:
                batch.drop_constraint(name, type_="unique")
    command.stamp(cfg, "0_10_oauth_code_used_at")


def test_upgrade_makes_social_accounts_and_memberships_unique(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    _without_link_constraints(alembic_db_url, alembic_cfg)

    command.upgrade(alembic_cfg, "head")

    assert "uq_social_accounts_provider_user" in _unique_constraints(
        alembic_db_url, "social_accounts"
    )
    assert "uq_group_memberships_member" in _unique_constraints(
        alembic_db_url, "group_memberships"
    )


def test_upgrade_stops_on_duplicate_social_accounts(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    _without_link_constraints(alembic_db_url, alembic_cfg)
    _add_subjects(alembic_db_url, "alice@example.com")
    with _engine(alembic_db_url).begin() as conn:
        for row_id in ("a1", "a2"):
            conn.execute(
                text(
                    "INSERT INTO social_accounts (id, subject_id, provider_id, "
                    "provider_user_id, created_at, updated_at) VALUES (:id, 's0', "
                    "'github', '1234', '2026-01-01', '2026-01-01')"
                ),
                {"id": row_id},
            )

    with pytest.raises(RuntimeError, match="github 1234"):
        command.upgrade(alembic_cfg, "head")
    assert _revision(alembic_db_url) == "0_10_oauth_code_used_at"


def test_upgrade_adds_the_group_invitation_and_otp_stores(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    """A database from before them: the baseline would create them."""
    command.upgrade(alembic_cfg, REVERSIBLE)
    with _engine(alembic_db_url).begin() as conn:
        conn.exec_driver_sql("DROP TABLE email_otp_codes")
        conn.exec_driver_sql("DROP TABLE invitation_grants")
        conn.exec_driver_sql("DROP TABLE invitations")
        with Operations(MigrationContext.configure(conn)).batch_alter_table(
            "groups"
        ) as batch:
            batch.drop_constraint("fk_groups_created_by_subjects", type_="foreignkey")
            batch.drop_column("created_by")
    command.stamp(alembic_cfg, "0_10_unique_links")

    command.upgrade(alembic_cfg, REVERSIBLE)

    engine = _engine(alembic_db_url)
    assert {"invitations", "email_otp_codes"} <= set(inspect(engine).get_table_names())
    assert "created_by" in {c["name"] for c in inspect(engine).get_columns("groups")}

    command.downgrade(alembic_cfg, "0_10_unique_links")

    inspector = inspect(_engine(alembic_db_url))
    assert not {"invitations", "email_otp_codes"} & set(inspector.get_table_names())
    assert "created_by" not in {c["name"] for c in inspector.get_columns("groups")}


def test_the_upgraded_schema_keeps_names_unique(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    """`uq_groups_name`, an index on expressions, which the schema comparison
    can't see on SQLite: a migration that made `groups` again from what SQLite
    reads back would lose it silently."""
    engine = _engine(alembic_db_url)
    if engine.dialect.name not in {"sqlite", "postgresql"}:
        pytest.skip("MariaDB has no index on expressions")
    command.upgrade(alembic_cfg, "head")
    insert = text(
        "INSERT INTO groups (id, name, description, is_active, created_at, "
        "updated_at) VALUES (:id, 'Sales', '', TRUE, '2026-01-01', '2026-01-01')"
    )
    with engine.begin() as conn:
        conn.execute(insert, {"id": "g1"})

    with pytest.raises(IntegrityError), engine.begin() as conn:
        conn.execute(insert, {"id": "g2"})


def test_upgrade_stops_on_a_column_the_host_added_to_groups(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    """On SQLite: the table made again from 0.14's would lose it, and its
    values. Elsewhere `parent_id` is dropped in place."""
    engine = _engine(alembic_db_url)
    if engine.dialect.name != "sqlite":
        pytest.skip("only SQLite makes groups again")
    command.upgrade(alembic_cfg, REVERSIBLE)
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE groups ADD COLUMN color VARCHAR(8)")

    with pytest.raises(RuntimeError, match=r"0\.14's.*: color"):
        command.upgrade(alembic_cfg, "head")

    assert _revision(alembic_db_url) == REVERSIBLE
    assert "color" in {c["name"] for c in inspect(engine).get_columns("groups")}


def test_upgrade_stops_on_groups_of_the_same_name_then_keeps_their_members(
    alembic_db_url: str, alembic_cfg: Config, capsys: pytest.CaptureFixture[str]
) -> None:
    """A database from before directories kept groups; the console let two
    groups have one name. The administrator renames one, and the owners stay
    as members."""
    command.upgrade(alembic_cfg, "0_12_oauth_code_auth_time")
    _add_subjects(alembic_db_url, "alice@example.com")
    engine = _checking_foreign_keys(alembic_db_url)
    with engine.begin() as conn:
        for group in ("g1", "g2"):
            conn.execute(
                text(
                    "INSERT INTO groups (id, name, description, is_active, "
                    "created_at, updated_at) VALUES (:id, 'Sales', '', :active, "
                    "'2026-01-01', '2026-01-01')"
                ),
                {"id": group, "active": True},
            )
            conn.execute(
                text(
                    "INSERT INTO group_memberships (id, group_id, subject_id, role, "
                    "added_at) VALUES (:id, :id, 's0', 'owner', '2026-01-01')"
                ),
                {"id": group},
            )

    # A host's Alembic, on its own connection, which checks foreign keys.
    with (
        pytest.raises(RuntimeError, match="share a name: 'Sales'"),
        engine.begin() as conn,
    ):
        run_neozen_migrations(conn)
    with engine.begin() as conn:
        conn.exec_driver_sql("UPDATE groups SET name = 'Sales 2' WHERE id = 'g2'")
        run_neozen_migrations(conn)

    assert _revision(alembic_db_url) == SCHEMA_REVISION
    assert "2 owners and admins of groups are plain members now" in (
        capsys.readouterr().err
    )
    with unreadable_name_index():
        indexes = {i["name"]: i for i in inspect(engine).get_indexes("groups")}
    assert "uq_groups_managed_by_name" not in indexes
    assert indexes["uq_groups_managed_by_external_id"]["unique"]
    with engine.connect() as conn:
        kept = conn.execute(
            text(
                "SELECT m.group_id, g.name FROM group_memberships m "
                "JOIN groups g ON g.id = m.group_id ORDER BY m.group_id"
            )
        ).all()
    assert [tuple(row) for row in kept] == [("g1", "Sales"), ("g2", "Sales 2")]
    with pytest.raises(IntegrityError, match="uq_groups_name"), engine.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO groups (id, name, description, is_active, created_at, "
            "updated_at) VALUES ('g3', 'Sales', '', TRUE, '2026-01-01', "
            "'2026-01-01')"
        )


# One row per table that refers to another, with what it refers to.
_ROWS = {
    "groups": "(id, name, description, is_active, created_at, updated_at) "
    "VALUES ('g1', 'Sales', '', TRUE, '2026-01-01', '2026-01-01')",
    "group_memberships": "(id, group_id, subject_id, role, added_at) "
    "VALUES ('m1', 'g1', 's0', 'owner', '2026-01-01')",
    "roles": "(id, name, description, permissions, is_system, created_at, updated_at) "
    "VALUES ('r1', 'seller', '', '[]', FALSE, '2026-01-01', '2026-01-01')",
    "group_role_assignments": "(id, group_id, role_id, granted_at) "
    "VALUES ('a1', 'g1', 'r1', '2026-01-01')",
    "oauth_clients": "(client_id, client_name, client_type, redirect_uris, "
    "allowed_scopes, allowed_grant_types, token_endpoint_auth_method, is_active, "
    "created_at) VALUES ('c1', 'app', 'public', '', '', '', 'none', TRUE, "
    "'2026-01-01')",
    "oauth_grants": "(client_id, subject_id, granted_at, scope) "
    "VALUES ('c1', 's0', '2026-01-01', '')",
}


@pytest.mark.parametrize("by", ["the host's Alembic", "the application's start"])
def test_a_0_9_database_keeps_its_rows_where_foreign_keys_are_checked(
    alembic_db_url: str, alembic_cfg: Config, db_url: str, by: str
) -> None:
    """On SQLite, making a table again drops the old one: the rows that refer
    to it go with it, or stop the upgrade."""
    command.upgrade(alembic_cfg, REVERSIBLE)
    command.downgrade(alembic_cfg, "0_9_1_rate_limit_locks")
    _add_subjects(alembic_db_url, "alice@example.com")
    engine = _checking_foreign_keys(alembic_db_url)
    with engine.begin() as conn:
        for table, row in _ROWS.items():
            conn.execute(text(f"INSERT INTO {table} {row}"))

    if by == "the host's Alembic":
        with engine.begin() as conn:
            run_neozen_migrations(conn)
    else:
        with engine.begin() as conn:  # made by create_all, and never stamped
            conn.exec_driver_sql(f"DROP TABLE {VERSION_TABLE}")
        anyio.run(prepare_schema, _async_engine(db_url))

    assert _revision(alembic_db_url) == SCHEMA_REVISION
    with engine.connect() as conn:
        counts = {
            table: conn.scalar(
                select(func.count()).select_from(Base.metadata.tables[table])
            )
            for table in ["subjects", *_ROWS]
        }
        pkce = conn.scalar(text("SELECT require_pkce FROM oauth_clients"))
    assert counts == dict.fromkeys(["subjects", *_ROWS], 1)
    assert pkce
    # The new foreign key does what it says.
    with engine.begin() as conn:
        conn.exec_driver_sql("UPDATE groups SET created_by = 's0'")
        conn.exec_driver_sql("DELETE FROM subjects WHERE id = 's0'")
        assert conn.execute(text("SELECT id, created_by FROM groups")).all() == [
            ("g1", None)
        ]


_HELD_ONCE = "uq_role_assignments_held_once"
_BEFORE_SCOPED_ROLES = "0_13_groups_managed_by"


_GLOBAL: Mapping[str, str] = {"scope_type": "GLOBAL"}


def _assign(
    conn: Connection,
    *,
    expires: int | None = None,
    scope: Mapping[str, str] = _GLOBAL,
    **values: str,
) -> None:
    """An assignment, as the table is then; `expires` is a year."""
    row = {"subject_id": "s0", "role_id": "r1", **scope} | values
    # Not reflected: SQLite warns it can't read the index on expressions.
    assignments = table(
        "role_assignments",
        column("granted_at", DateTime()),
        column("expires_at", DateTime()),
        *map(column, row),
    )
    conn.execute(
        assignments.insert().values(
            granted_at=datetime(2026, 1, 1, tzinfo=UTC),
            expires_at=expires and datetime(expires, 1, 1, tzinfo=UTC),
            **row,
        )
    )


def _with_a_role(url: str, cfg: Config) -> Engine:
    """A database from before scoped roles, with a subject and two roles."""
    command.upgrade(cfg, _BEFORE_SCOPED_ROLES)
    _add_subjects(url, "alice@example.com")
    engine = _checking_foreign_keys(url)
    with engine.begin() as conn:
        for role in ("r1", "r2"):
            conn.execute(
                text(
                    "INSERT INTO roles (id, name, description, permissions, "
                    "is_system, created_at, updated_at) VALUES (:id, :id, '', "
                    "'a:b', FALSE, '2026-01-01', '2026-01-01')"
                ),
                {"id": role},
            )
    return engine


def test_upgrade_merges_assignments_stored_twice(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    """Each time the one that lasts longest stays, so nobody loses access."""
    engine = _with_a_role(alembic_db_url, alembic_cfg)
    with engine.begin() as conn:
        _assign(conn, id="g-2027", expires=2027)
        _assign(conn, id="g-forever")
        _assign(conn, id="g-2028", expires=2028)
        _assign(conn, id="t-2027", scope=_team("a"), expires=2027)
        _assign(conn, id="t-2028", scope=_team("a"), expires=2028)
        _assign(conn, id="t-2026", scope=_team("a"), expires=2026)
        _assign(conn, id="e-1", scope=_team("e"))
        _assign(conn, id="e-2", scope=_team("e"))
        # None of these is another's.
        _assign(conn, id="other-team", scope=_team("b"))
        _assign(conn, id="other-role", role_id="r2")
        _assign(conn, id="resource", scope_type="RESOURCE", scope_id="a")

    command.upgrade(alembic_cfg, REVERSIBLE)

    with engine.connect() as conn:
        kept = set(conn.scalars(text("SELECT id FROM role_assignments")))
    assert kept == {
        "g-forever",
        "t-2028",
        "e-1",
        "other-team",
        "other-role",
        "resource",
    }
    if engine.dialect.name in {"sqlite", "postgresql"}:
        with pytest.raises(IntegrityError, match=_HELD_ONCE), engine.begin() as conn:
            _assign(conn, id="again")


def test_upgrade_stops_on_roles_in_a_team_then_goes_on_once_converted(
    alembic_db_url: str, alembic_cfg: Config, capsys: pytest.CaptureFixture[str]
) -> None:
    engine = _with_a_role(alembic_db_url, alembic_cfg)
    command.upgrade(alembic_cfg, REVERSIBLE)
    with engine.begin() as conn:
        _assign(conn, id="t", scope=_team("a"))
        _assign(conn, id="g")
        conn.execute(
            text(
                "INSERT INTO organizations (id, name, slug, plan, is_active, "
                "settings_json, created_at, updated_at) VALUES ('o1', 'O', 'o', "
                "'pro', TRUE, '{}', '2026-01-01', '2026-01-01')"
            )
        )

        # Offered by an organization's invitation, as 0.14 allowed.
        conn.execute(
            text(
                "INSERT INTO invitations (id, token_hash, email, role_names_json, "
                "group_ids_json, message, status, organization_id, as_member, "
                "by_application, created_at, expires_at) VALUES ('i1', 'h1', "
                "'eve@example.com', '[]', '[]', '', 'pending', 'o1', FALSE, TRUE, "
                "'2026-01-01', '2026-01-08')"
            )
        )
        conn.execute(
            text(
                "INSERT INTO invitation_grants (id, invitation_id, role_id, "
                "scope_type, scope_id) VALUES ('ig1', 'i1', 'r1', 'team', 'a')"
            )
        )

    with pytest.raises(
        RuntimeError,
        match=r"team scope \(role_assignments: 1, .*invitation_grants: 1\)",
    ):
        command.upgrade(alembic_cfg, "head")
    assert _revision(alembic_db_url) == REVERSIBLE
    with engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE role_assignments SET scope_type = 'ORGANIZATION' WHERE id = 't'"
            )
        )
    with pytest.raises(RuntimeError, match=r"invitation_grants: 1\)"):
        command.upgrade(alembic_cfg, "head")
    with engine.begin() as conn:
        conn.execute(
            text(
                "UPDATE invitation_grants SET scope_type = 'organization', "
                "scope_id = 'o1'"
            )
        )
    command.upgrade(alembic_cfg, "head")

    assert "organizations' plans dropped: o1 (pro)" in capsys.readouterr().err
    with engine.begin() as conn:
        kept = conn.execute(text("SELECT id, scope_type FROM role_assignments"))
        assert sorted(map(tuple, kept)) == [("g", "GLOBAL"), ("t", "ORGANIZATION")]
    if engine.dialect.name != "sqlite":
        with pytest.raises(DBAPIError), engine.begin() as conn:
            _assign(conn, id="again", scope=_team("b"))


def _team(scope_id: str) -> dict[str, str]:
    return {"scope_type": "TEAM", "scope_id": scope_id}


def test_a_host_uses_the_new_scope_in_the_same_transaction(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    """On PostgreSQL, a value added to an enum can't be used until it commits."""
    engine = _with_a_role(alembic_db_url, alembic_cfg)
    with engine.begin() as conn:
        _assign(conn, id="before")

    with engine.begin() as conn:
        run_neozen_migrations(conn)
        _assign(conn, id="o", scope_type="ORGANIZATION", scope_id="org1")
        _assign(conn, id="p", scope_type="RESOURCE", scope_id="42", resource_type="p")
        _assign(conn, id="d", scope_type="RESOURCE", scope_id="42", resource_type="d")

    with engine.connect() as conn:
        rows = conn.execute(
            text("SELECT id, CAST(scope_type AS varchar(16)) FROM role_assignments")
        )
        assert {tuple(row) for row in rows} == {
            ("before", "GLOBAL"),
            ("o", "ORGANIZATION"),
            ("p", "RESOURCE"),
            ("d", "RESOURCE"),
        }


@pytest.mark.parametrize(
    "scope",
    [
        {"scope_type": "ORGANIZATION", "scope_id": "org1"},
        {"scope_type": "RESOURCE", "scope_id": "42", "resource_type": "project"},
    ],
    ids=["organization", "typed resource"],
)
def test_a_downgrade_doesnt_widen_a_role(
    alembic_db_url: str, alembic_cfg: Config, scope: dict[str, str]
) -> None:
    engine = _with_a_role(alembic_db_url, alembic_cfg)
    command.upgrade(alembic_cfg, REVERSIBLE)
    with engine.begin() as conn:
        _assign(conn, id="global")
        _assign(conn, id="scoped", scope=scope)

    with pytest.raises(RuntimeError, match="1 role assignments are in"):
        command.downgrade(alembic_cfg, _BEFORE_SCOPED_ROLES)

    # Refused before anything is undone: on SQLite, each revision commits.
    with engine.begin() as conn:
        assert inspect(conn).has_table("organization_memberships")
        assert inspect(conn).has_table("invitation_grants")
        conn.execute(text("DELETE FROM role_assignments WHERE id = 'scoped'"))
    command.downgrade(alembic_cfg, _BEFORE_SCOPED_ROLES)
    command.upgrade(alembic_cfg, REVERSIBLE)  # and back

    with engine.connect() as conn:
        assert list(conn.scalars(text("SELECT id FROM role_assignments"))) == ["global"]


def test_invitations_from_before_grants_stay(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    previous = "0_13_organization_members"
    command.upgrade(alembic_cfg, previous)
    _add_subjects(alembic_db_url, "alice@example.com")
    engine = _checking_foreign_keys(alembic_db_url)

    def invite(conn: Connection, invitation_id: str, **values: str) -> None:
        table = Table("invitations", MetaData(), autoload_with=conn)
        conn.execute(
            table.insert().values(
                id=invitation_id,
                token_hash=invitation_id,
                email="bob@example.com",
                invited_by="s0",
                group_ids_json="[]",
                role_names_json="[]",
                message="",
                status="pending",
                created_at=datetime(2026, 1, 1, tzinfo=UTC),
                expires_at=datetime(2030, 1, 1, tzinfo=UTC),
                **values,
            )
        )

    with engine.begin() as conn:
        invite(conn, "before")
    command.upgrade(alembic_cfg, REVERSIBLE)
    with engine.begin() as conn:
        for organization in ("o1", "o2"):
            table = Table("organizations", MetaData(), autoload_with=conn)
            conn.execute(
                table.insert().values(
                    id=organization,
                    name=organization,
                    slug=organization,
                    plan="free",
                    is_active=True,
                    settings_json="{}",
                    created_at=datetime(2026, 1, 1, tzinfo=UTC),
                    updated_at=datetime(2026, 1, 1, tzinfo=UTC),
                )
            )
        invite(conn, "to-o1", organization_id="o1")
        invite(conn, "to-o2", organization_id="o2")
        conn.execute(text("DELETE FROM organizations WHERE id = 'o2'"))

    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT id, organization_id, as_member, by_application "
                "FROM invitations ORDER BY id"
            )
        ).all()
    assert [(i, o, bool(m), bool(a)) for i, o, m, a in rows] == [
        ("before", None, False, False),
        ("to-o1", "o1", False, False),
        # The database forgets an organization that is deleted.
        ("to-o2", None, False, False),
    ]

    command.downgrade(alembic_cfg, previous)

    with engine.connect() as conn:
        left = set(conn.scalars(text("SELECT id FROM invitations")))
    assert left == {"before", "to-o2"}
    assert not inspect(_engine(alembic_db_url)).has_table("invitation_grants")
    command.upgrade(alembic_cfg, REVERSIBLE)


_BEFORE_GROUP_ROLES = "0_13_downgrade_check"


def _with_group_roles(url: str, cfg: Config) -> Engine:
    """A 0.13 database: a group whose roles r1 and r2 gave nothing."""
    engine = _with_a_role(url, cfg)
    command.upgrade(cfg, _BEFORE_GROUP_ROLES)
    with engine.begin() as conn:
        conn.execute(text(f"INSERT INTO groups {_ROWS['groups']}"))
        for assignment, role, granted in [
            ("first", "r1", "2026-01-01"),
            ("again", "r1", "2026-02-01"),
            ("other", "r2", "2026-03-01"),
        ]:
            conn.execute(
                text(
                    "INSERT INTO group_role_assignments (id, group_id, role_id, "
                    "granted_at) VALUES (:id, 'g1', :role, :granted)"
                ),
                {"id": assignment, "role": role, "granted": granted},
            )
    return engine


def test_the_upgrade_expires_the_roles_of_groups(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    """They start to give rights: nobody gains one by the upgrade."""
    engine = _with_group_roles(alembic_db_url, alembic_cfg)
    upgraded_at = datetime.now(UTC)

    command.upgrade(alembic_cfg, "head")

    with engine.connect() as conn:
        rows = conn.execute(
            select(
                column("id"),
                column("scope_type"),
                column("expires_at", DateTime(timezone=True)),
            )
            .select_from(table("group_role_assignments"))
            .order_by(column("id"))
        ).all()
    assert [(i, scope) for i, scope, _ in rows] == [
        ("first", "GLOBAL"),
        ("other", "GLOBAL"),
    ]
    assert all(
        upgraded_at <= ensure_utc(expires) <= datetime.now(UTC) for *_, expires in rows
    )
    if engine.dialect.name in {"sqlite", "postgresql"}:
        with (
            pytest.raises(IntegrityError, match="uq_group_role_assignments"),
            engine.begin() as conn,
        ):
            conn.execute(
                text(
                    "INSERT INTO group_role_assignments (id, group_id, role_id, "
                    "granted_at) VALUES ('twice', 'g1', 'r1', '2026-04-01')"
                )
            )


def test_a_downgrade_doesnt_make_a_group_role_global(
    alembic_db_url: str, alembic_cfg: Config
) -> None:
    engine = _with_group_roles(alembic_db_url, alembic_cfg)
    command.upgrade(alembic_cfg, REVERSIBLE)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO group_role_assignments (id, group_id, role_id, "
                "granted_at, scope_type, scope_id) "
                "VALUES ('scoped', 'g1', 'r1', '2026-04-01', 'ORGANIZATION', 'o1')"
            )
        )

    with pytest.raises(RuntimeError, match="1 group role assignments are in"):
        command.downgrade(alembic_cfg, _BEFORE_GROUP_ROLES)

    with engine.begin() as conn:
        conn.execute(text("DELETE FROM group_role_assignments WHERE id = 'scoped'"))
    command.downgrade(alembic_cfg, _BEFORE_GROUP_ROLES)
    columns = {
        c["name"]
        for c in inspect(_engine(alembic_db_url)).get_columns("group_role_assignments")
    }
    assert "expires_at" not in columns
    assert "scope_type" not in columns
    command.upgrade(alembic_cfg, REVERSIBLE)  # and back

    with engine.connect() as conn:
        kept = set(conn.scalars(text("SELECT id FROM group_role_assignments")))
    assert kept == {"first", "other"}


def test_api_tokens_come_and_go(alembic_db_url: str, alembic_cfg: Config) -> None:
    """The downgrade drops the tokens: the version before has none."""
    command.upgrade(alembic_cfg, REVERSIBLE)
    _add_subjects(alembic_db_url, "alice@example.com")
    engine = _engine(alembic_db_url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO api_tokens (id, subject_id, name, token_hash, hint, "
                "scopes, created_at) VALUES ('t', 's0', 'ci', 'h', 'nzt_', '', "
                "'2026-11-28')"
            )
        )

    command.downgrade(alembic_cfg, "0_14_group_roles")

    assert not inspect(_engine(alembic_db_url)).has_table("api_tokens")
    command.upgrade(alembic_cfg, REVERSIBLE)
    with engine.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM api_tokens")) == 0
