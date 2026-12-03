"""Groups that a directory, or a rule of the application's, keeps."""

from __future__ import annotations

from functools import partial
from typing import Any

import pytest
from advanced_alchemy.exceptions import IntegrityError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from neozen.core.groups import GroupService, MembersChange
from neozen.core.groups.service import GroupNotFoundError
from neozen.core.organizations import APPLICATION
from neozen.core.scim.errors import SCIMUniquenessError
from neozen.core.scim.models import Group as SCIMGroup
from neozen.storage.sqlalchemy import SubjectRepository
from neozen.storage.sqlalchemy.models import GroupMembership
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
)
from neozen.storage.sqlalchemy.scim import SCIMGroupAdapter
from tests.concurrency import at_once

pytestmark = pytest.mark.anyio

Sessions = async_sessionmaker[AsyncSession]
KEEPER = "scim"


def _groups(session: AsyncSession) -> GroupService[Any, Any]:
    return GroupService(
        GroupRepository(session=session), GroupMembershipRepository(session=session)
    )


async def _subjects(
    session_factory: Sessions, *names: str, active: bool = True
) -> None:
    async with session_factory() as session:
        for name in names:
            await SubjectRepository(session=session).create(
                id=name, email=f"{name}@example.com", is_active=active
            )
        await session.commit()


async def _group(session_factory: Sessions, *members: str, name: str = "Sales") -> str:
    async with session_factory() as session:
        group = await _groups(session).create_group(name, managed_by=KEEPER)
        await _groups(session).set_members(group.id, members, managed_by=KEEPER)
        await session.commit()
        return group.id


async def _members(session_factory: Sessions, group_id: str) -> set[str]:
    async with session_factory() as session:
        return {m.subject_id for m in await _groups(session).list_members(group_id)}


async def test_the_members_follow(session_factory: Sessions) -> None:
    await _subjects(session_factory, "ann", "bob", "eve")
    group_id = await _group(session_factory, "ann", "bob")

    async with session_factory() as session:
        groups = _groups(session)
        changed = await groups.set_members(group_id, ["bob", "eve"], managed_by=KEEPER)
        again = await groups.set_members(group_id, ["bob", "eve"], managed_by=KEEPER)
        await session.commit()

    assert changed == MembersChange(frozenset({"eve"}), frozenset({"ann"}))
    assert again == MembersChange()
    async with session_factory() as session:
        members = await _groups(session).list_members(group_id)
        assert {m.subject_id for m in members} == {"bob", "eve"}
        assert all(m.joined_at is not None for m in members)


async def test_additions_at_the_same_time_are_all_kept(
    session_factory: Sessions,
) -> None:
    """A directory sends several changes of one group at once, some twice."""
    names = [f"p{n}" for n in range(6)]
    await _subjects(session_factory, *names, "leaver")
    group_id = await _group(session_factory, "leaver")

    async def change(name: str) -> None:
        async with session_factory() as session:
            await _groups(session).change_members(
                group_id, add=[name], remove=["leaver"], managed_by=KEEPER
            )
            await session.commit()

    await at_once(*(partial(change, name) for name in names * 2))

    assert await _members(session_factory, group_id) == set(names)


async def test_two_lists_at_the_same_time_leave_one_of_them(
    session_factory: Sessions,
) -> None:
    await _subjects(session_factory, "ann", "bob", "eve", "zoe")
    group_id = await _group(session_factory)

    async def replace(*names: str) -> None:
        async with session_factory() as session:
            await _groups(session).set_members(group_id, names, managed_by=KEEPER)
            await session.commit()

    await at_once(partial(replace, "ann", "bob"), partial(replace, "eve", "zoe"))

    assert await _members(session_factory, group_id) in ({"ann", "bob"}, {"eve", "zoe"})


async def test_principals(session_factory: Sessions) -> None:
    await _subjects(session_factory, "ann", "bob")
    await _subjects(session_factory, "disabled", active=False)
    sales = await _group(session_factory, "ann", "disabled")
    closed = await _group(session_factory, "ann", name="Closed")
    async with session_factory() as session:
        repository = GroupRepository(session=session)
        group = await repository.get_by_id(closed)
        assert group is not None
        await repository.update_obj(group, is_active=False)
        ours = await _groups(session).create_group("Ours")
        await _groups(session).add_member(ours.id, "ann", actor_id=APPLICATION)
        await session.commit()

    async with session_factory() as session:
        groups = _groups(session)
        principals = await groups.principals_of(["ann", "bob", "disabled", "nobody"])
        none = await groups.principals_of([])

    assert principals == {
        "ann": frozenset({"ann", sales, ours.id}),
        "bob": frozenset({"bob"}),
        "disabled": frozenset(),
        "nobody": frozenset(),
    }
    assert none == {}


async def test_more_people_than_one_query_takes(
    session_factory: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("neozen.storage.sqlalchemy.repositories.MAX_IDS", 2)
    names = [f"p{n}" for n in range(5)]
    await _subjects(session_factory, *names)
    group_id = await _group(session_factory, *names)

    async with session_factory() as session:
        groups = _groups(session)
        principals = await groups.principals_of(names)
        left = await groups.set_members(group_id, [], managed_by=KEEPER)
        await session.commit()

    assert principals == {name: frozenset({name, group_id}) for name in names}
    assert left.left == frozenset(names)
    assert await _members(session_factory, group_id) == set()


async def test_deleting_one_removes_its_members(session_factory: Sessions) -> None:
    await _subjects(session_factory, "ann", "bob")
    group_id = await _group(session_factory, "ann", "bob")

    async with session_factory() as session:
        await _groups(session).delete_group(group_id, managed_by=KEEPER)
        await session.commit()

    async with session_factory() as session:
        statement = select(func.count()).select_from(GroupMembership)
        assert await session.scalar(statement) == 0


@pytest.mark.parametrize(
    "second",
    [
        {"name": "Sales", "external_id": "x2"},
        {"name": "Sellers", "external_id": "x1"},
    ],
    ids=["name", "external id"],
)
async def test_unique_for_one_keeper_in_the_database(
    session_factory: Sessions, second: dict[str, str]
) -> None:
    """Two creations at once both pass the service's check."""
    first = {"name": "Sales", "external_id": "x1"}
    async with session_factory() as session:
        repository = GroupRepository(session=session)
        await repository.create(id="g1", managed_by=KEEPER, **first)
        # Another keeper's, and administrators'.
        await repository.create(id="g2", managed_by="hr", **first)
        await repository.create(id="g3", **first)
        await session.commit()

        with pytest.raises(IntegrityError):
            await repository.create(id="g5", managed_by=KEEPER, **second)


async def test_administrators_have_a_name_once_in_the_database(
    session_factory: Sessions,
) -> None:
    """Where an index can read an absent keeper as one: not MariaDB's."""
    async with session_factory() as session:
        if session.get_bind().dialect.name == "mysql":
            pytest.skip("MariaDB has no index on expressions")
        repository = GroupRepository(session=session)
        await repository.create(id="g1", name="Sales")
        with pytest.raises(IntegrityError):
            await repository.create(id="g2", name="Sales")


@pytest.mark.parametrize("how", ["change_members", "set_members", "delete_group"])
async def test_deleted_before_the_lock(
    session_factory: Sessions,
    async_engine: AsyncEngine,
    how: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """It isn't found, rather than members of no group (SQLite, where nothing
    checks the foreign keys) or a failure (PostgreSQL)."""
    await _subjects(session_factory, "ann")
    group_id = await _group(session_factory)
    # A host's engine, which doesn't ask SQLite to check them.
    engine = create_async_engine(async_engine.url)

    async with async_sessionmaker(engine)() as session:
        groups = _groups(session)
        find = groups.group_repository.get_by_id

        async def then_gone(group_id: str) -> Any:
            found = await find(group_id)
            async with session_factory() as other:
                await _groups(other).delete_group(group_id, managed_by=KEEPER)
                await other.commit()
            return found

        monkeypatch.setattr(groups.group_repository, "get_by_id", then_gone)
        arguments: dict[str, Any] = {
            "change_members": {"add": ["ann"]},
            "set_members": {"subject_ids": ["ann"]},
            "delete_group": {},
        }[how]
        with pytest.raises(GroupNotFoundError):
            await getattr(groups, how)(group_id, managed_by=KEEPER, **arguments)
    await engine.dispose()

    async with session_factory() as session:
        rows = select(func.count()).select_from(GroupMembership)
        assert await session.scalar(rows) == 0


async def test_an_empty_external_id_removes_it(session_factory: Sessions) -> None:
    async with session_factory() as session:
        groups = _groups(session)
        options: dict[str, Any] = {"managed_by": KEEPER}
        one = await groups.create_group("One", external_id="x1", **options)
        renamed = await groups.update_group(one.id, name="First", **options)
        assert renamed.external_id == "x1"
        cleared = await groups.update_group(one.id, external_id="", **options)
        assert cleared.external_id is None
        for name in ("Two", "Three"):  # and none is taken
            await groups.create_group(name, external_id="", **options)


async def test_a_failing_database_isnt_a_name_taken(
    session_factory: Sessions, async_engine: AsyncEngine
) -> None:
    """The directory would be told that the group exists already."""
    if async_engine.dialect.name != "sqlite":
        pytest.skip("a lock that times out")
    group_id = await _group(session_factory)
    impatient = create_async_engine(
        async_engine.url.update_query_dict({"timeout": "0.1"})
    )

    async with (
        async_engine.connect() as holder,
        async_sessionmaker(impatient)() as session,
    ):
        await holder.exec_driver_sql("BEGIN IMMEDIATE")
        adapter = SCIMGroupAdapter(session, KEEPER)
        for failing in (
            adapter.create(SCIMGroup(display_name="New")),
            adapter.update(group_id, SCIMGroup(display_name="Other")),
        ):
            with pytest.raises(Exception, match=r"locked|statement") as failed:
                await failing
            assert not isinstance(failed.value, SCIMUniquenessError)
            await session.rollback()
    await impatient.dispose()
