"""What every storage backend must do, on the backends themselves.

The services rely on these: revoking "where revoked_at is NULL" must find
rows, and single-use things rest on `claim`, `swap` and `delete` being
decided in the database.
"""

from __future__ import annotations

import dataclasses
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import peewee
import pytest
from databases import Database
from sqlalchemy import DateTime, String
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import NullPool
from tortoise import Tortoise, fields
from tortoise.models import Model as TortoiseModel

from neozen.core.repository import DoesNotExist
from neozen.storage.peewee import PeeweeRepository
from neozen.storage.sql import SQLRepository
from neozen.storage.sqlalchemy.base import create_engine
from neozen.storage.sqlalchemy.repositories import NeoZenRepository
from neozen.storage.tortoise import TortoiseRepository

USED = datetime(2026, 1, 1, tzinfo=UTC)


EARLIER = datetime(2026, 1, 2, 11, tzinfo=UTC)
NOON = datetime(2026, 1, 2, 12, tzinfo=UTC)
LATER = datetime(2026, 1, 2, 13, tzinfo=UTC)


class _Base(DeclarativeBase):
    pass


class SQLAlchemyTicket(_Base):
    __tablename__ = "tickets"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class SQLAlchemyTickets(NeoZenRepository[SQLAlchemyTicket]):
    model_type = SQLAlchemyTicket


@dataclasses.dataclass
class SQLTicket:
    id: str
    name: str
    used_at: Any = None


class SQLTickets(SQLRepository[SQLTicket]):
    model_type = SQLTicket
    table_name = "tickets"
    primary_key = "id"


_peewee_db = peewee.Proxy()


class PeeweeTicket(peewee.Model):
    id = peewee.CharField(primary_key=True, max_length=64)
    name = peewee.CharField(max_length=64)
    used_at = peewee.DateTimeField(null=True)

    class Meta:
        database = _peewee_db
        table_name = "tickets"


class PeeweeTickets(PeeweeRepository[PeeweeTicket]):
    model_type = PeeweeTicket


class TortoiseTicket(TortoiseModel):
    id = fields.CharField(max_length=64, primary_key=True)
    name = fields.CharField(max_length=64)
    used_at = fields.DatetimeField(null=True)

    class Meta(TortoiseModel.Meta):
        table = "tickets"


class TortoiseTickets(TortoiseRepository[TortoiseTicket]):
    model_type = TortoiseTicket


@pytest.fixture(params=["sqlalchemy", "sql", "peewee", "tortoise"])
async def repository(
    request: pytest.FixtureRequest, tmp_path: Path, database_url: str
) -> AsyncIterator[Any]:
    """SQLAlchemy and `databases` on the test database; the others on SQLite."""
    path = tmp_path / "contract.db"
    if request.param in {"sqlalchemy", "sql"}:
        if request.param == "sql" and database_url.startswith("mysql"):
            pytest.skip("SQLRepository: SQLite and PostgreSQL only (RETURNING)")
        engine = create_engine(database_url, poolclass=NullPool)
        async with engine.begin() as connection:
            await connection.run_sync(_Base.metadata.create_all)
        if request.param == "sqlalchemy":
            async with AsyncSession(engine, expire_on_commit=False) as session:
                yield SQLAlchemyTickets(session=session)
        else:
            database = Database(database_url)
            await database.connect()
            yield SQLTickets(database)
            await database.disconnect()
        await engine.dispose()
    elif request.param == "peewee":
        db = peewee.SqliteDatabase(str(path), thread_safe=True)
        _peewee_db.initialize(db)
        db.connect(reuse_if_open=True)
        db.create_tables([PeeweeTicket])
        yield PeeweeTickets(db)
        db.close()
    else:
        await Tortoise.init(db_url=f"sqlite://{path}", modules={"models": [__name__]})
        await Tortoise.generate_schemas()
        yield TortoiseTickets()
        await Tortoise.close_connections()


@pytest.mark.anyio
async def test_a_none_filter_finds_null_rows(repository: Any) -> None:
    await repository.create(id="a", name="x", used_at=None)
    await repository.create(id="b", name="x", used_at=USED)

    found = await repository.get_many_by(name="x", used_at=None)

    assert [ticket.id for ticket in found] == ["a"]
    assert (await repository.get_one_by(used_at=None)).id == "a"
    assert await repository.count(used_at=None) == 1
    assert await repository.exists(used_at=None)


@pytest.mark.anyio
async def test_a_missing_row_raises(repository: Any) -> None:
    with pytest.raises(DoesNotExist):
        await repository.get_one_by(id="nope")


@pytest.mark.anyio
async def test_a_second_delete_raises(repository: Any) -> None:
    ticket = await repository.create(id="a", name="x", used_at=None)
    stale = await repository.get_one_by(id="a")

    await repository.delete(ticket)

    with pytest.raises(DoesNotExist):
        await repository.delete(stale)


@pytest.mark.anyio
async def test_only_the_first_claim_wins(repository: Any) -> None:
    ticket = await repository.create(id="a", name="x", used_at=None)

    assert await repository.claim(ticket, "used_at", USED)
    assert ticket.used_at == USED
    assert not await repository.claim(ticket, "used_at", USED)

    assert await repository.count(used_at=None) == 0


@pytest.mark.anyio
async def test_a_claim_is_decided_by_the_stored_row(repository: Any) -> None:
    """Another request's copy still says NULL: the database knows better."""
    first = await repository.create(id="a", name="x", used_at=None)
    assert await repository.claim(first, "used_at", USED)

    @dataclasses.dataclass
    class StaleCopy:
        id: str = "a"
        pk: str = "a"
        used_at: Any = None

        def get_id(self) -> str:
            return self.id

    assert not await repository.claim(StaleCopy(), "used_at", USED)


@pytest.mark.anyio
async def test_claim_leaves_other_rows_alone(repository: Any) -> None:
    a = await repository.create(id="a", name="x", used_at=None)
    await repository.create(id="b", name="x", used_at=None)

    await repository.claim(a, "used_at", USED)

    assert [t.id for t in await repository.get_many_by(used_at=None)] == ["b"]


@pytest.mark.anyio
async def test_a_swap_is_decided_by_the_stored_row(repository: Any) -> None:
    """Another request changed it since this copy was read: it stays."""
    ticket = await repository.create(id="a", name="old", used_at=None)
    stale = await repository.get_one_by(id="a")

    assert await repository.swap(ticket, "name", "old", "new")
    assert ticket.name == "new"
    assert not await repository.swap(stale, "name", "old", "older")

    assert (await repository.get_one_by(id="a")).name == "new"


@pytest.mark.anyio
async def test_a_swap_to_the_same_value_is_a_check(repository: Any) -> None:
    """It counts the row it matched, changed or not: TOTP checks a secret so."""
    ticket = await repository.create(id="a", name="old", used_at=None)
    stale = await repository.get_one_by(id="a")

    assert await repository.swap(ticket, "name", "old", "old")
    assert await repository.swap(ticket, "name", "old", "new")
    assert not await repository.swap(stale, "name", "old", "old")


@pytest.mark.anyio
async def test_a_swap_from_none_matches_null(repository: Any) -> None:
    ticket = await repository.create(id="a", name="x", used_at=None)
    stale = await repository.get_one_by(id="a")

    assert await repository.swap(ticket, "used_at", None, NOON)
    assert not await repository.swap(stale, "used_at", None, LATER)

    assert not await repository.advance(ticket, "used_at", EARLIER)  # stored


@pytest.mark.anyio
async def test_advance_only_goes_up(repository: Any) -> None:
    """From NULL, or from a lower value: a passkey's counter, a TOTP step."""
    ticket = await repository.create(id="a", name="x", used_at=None)

    assert await repository.advance(ticket, "used_at", NOON)
    assert not await repository.advance(ticket, "used_at", NOON)
    assert not await repository.advance(ticket, "used_at", EARLIER)
    assert await repository.advance(ticket, "used_at", LATER)

    assert not await repository.advance(ticket, "used_at", LATER)  # stored


@pytest.mark.anyio
async def test_pages_follow_the_primary_key(repository: Any) -> None:
    """Without an order, pages could repeat or skip rows."""
    for key in ("d", "b", "e", "a", "c"):
        await repository.create(id=key, name="x", used_at=None)

    pages = [
        await repository.get_many_by(name="x", limit=2, offset=offset)
        for offset in (0, 2, 4)
    ]

    assert [[t.id for t in page] for page in pages] == [["a", "b"], ["c", "d"], ["e"]]
    assert [t.id for t in await repository.get_many_by(name="x", offset=3)] == [
        "d",
        "e",
    ]
