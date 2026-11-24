"""Groups that a directory, or a rule of the application's, keeps."""

from __future__ import annotations

from typing import Any

import anyio
import pytest
from advanced_alchemy.exceptions import IntegrityError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.groups import GroupService, MembersChange
from neozen.storage.sqlalchemy import SubjectRepository
from neozen.storage.sqlalchemy.models import GroupMembership
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
)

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
        assert {(m.subject_id, m.role) for m in members} == {
            ("bob", "member"),
            ("eve", "member"),
        }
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

    async with anyio.create_task_group() as tasks:
        for name in names * 2:
            tasks.start_soon(change, name)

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

    async with anyio.create_task_group() as tasks:
        tasks.start_soon(replace, "ann", "bob")
        tasks.start_soon(replace, "eve", "zoe")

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
        ours = await _groups(session).create_group("Ours", owner_id="ann")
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
        # Another keeper's, and administrators', who may have several.
        await repository.create(id="g2", managed_by="hr", **first)
        await repository.create(id="g3", **first)
        await repository.create(id="g4", **first)
        await session.commit()

        with pytest.raises(IntegrityError):
            await repository.create(id="g5", managed_by=KEEPER, **second)
