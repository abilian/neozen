"""What 0.15 removes warns, and says what to write instead, at the caller."""

from __future__ import annotations

import re
import warnings
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.admin.services import AdminService
from neozen.core.authz import AuthorizationService, Scope, ScopeType
from neozen.core.groups import GroupRole, GroupService, InvitationConfig
from neozen.core.groups.invitations import InvitationService
from neozen.core.organizations import APPLICATION
from neozen.storage.sqlalchemy.factories import role_service
from neozen.storage.sqlalchemy.models import Subject
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
    InvitationRepository,
)

pytestmark = pytest.mark.anyio


@pytest.fixture
async def session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        session.add_all(Subject(id=s, email=f"{s}@example.com") for s in ("ann", "bob"))
        await session.flush()
        await role_service(session).create_role("viewer", ["project:read"])
        yield session


@pytest.fixture
def groups(session: AsyncSession) -> GroupService[Any, Any]:
    return GroupService(
        GroupRepository(session=session), GroupMembershipRepository(session=session)
    )


async def _group(groups: GroupService[Any, Any]) -> str:
    return (await groups.create_group("Sales")).id


async def _owner(groups: GroupService[Any, Any], _: AsyncSession) -> None:
    await groups.create_group("Sales", owner_id="ann")


async def _membership_role(groups: GroupService[Any, Any], _: AsyncSession) -> None:
    group = await _group(groups)
    await groups.add_member(group, "bob", role=GroupRole.ADMIN, actor_id=APPLICATION)


async def _change_role(groups: GroupService[Any, Any], _: AsyncSession) -> None:
    group = await _group(groups)
    with warnings.catch_warnings(action="error"):  # this one doesn't warn
        await groups.add_member(group, "bob", actor_id=APPLICATION)
    await groups.change_role(group, "bob", GroupRole.ADMIN, actor_id=APPLICATION)


async def _member_role(groups: GroupService[Any, Any], _: AsyncSession) -> None:
    await groups.get_member_role(await _group(groups), "bob")


async def _no_actor(groups: GroupService[Any, Any], _: AsyncSession) -> None:
    await groups.add_member(await _group(groups), "bob", actor_id=None)


async def _no_actor_removing(groups: GroupService[Any, Any], _: AsyncSession) -> None:
    group = await _group(groups)
    await groups.add_member(group, "bob", actor_id=APPLICATION)
    await groups.remove_member(group, "bob", actor_id=None)


async def _invited_to_groups(
    groups: GroupService[Any, Any], session: AsyncSession
) -> None:
    invitations = InvitationService(
        InvitationConfig(), InvitationRepository(session=session), "key"
    )
    await invitations.create_invitation(
        "carol@example.com", invited_by=APPLICATION, group_ids=[await _group(groups)]
    )


async def _parent(_: GroupService[Any, Any], session: AsyncSession) -> None:
    console = AdminService(session)
    parent = await console.create_group("Parent")
    await console.create_group("Child", parent_id=parent.id)


async def _plan(_: GroupService[Any, Any], session: AsyncSession) -> None:
    await AdminService(session).create_organization("Agency", "agency", plan="pro")


async def _plan_changed(_: GroupService[Any, Any], session: AsyncSession) -> None:
    console = AdminService(session)
    with warnings.catch_warnings(action="error"):  # the default doesn't warn
        agency = await console.create_organization("Agency", "agency")
    await console.update_organization(agency.id, plan="pro")


async def _team_scope(_: GroupService[Any, Any], __: AsyncSession) -> None:
    Scope(ScopeType.TEAM, "t1")


async def _team_given(_: GroupService[Any, Any], session: AsyncSession) -> None:
    await role_service(session).assign_role(
        "ann", "viewer", scope_type=ScopeType.TEAM, scope_id="t1"
    )


async def _team_checked(_: GroupService[Any, Any], session: AsyncSession) -> None:
    await AuthorizationService(role_service(session)).has_permission(
        "ann", "project:read", scope_type=ScopeType.TEAM, scope_id="t1"
    )


USES: dict[str, tuple[Callable[..., Awaitable[None]], str]] = {
    "owner_id": (_owner, "create_group(owner_id=…)"),
    "add_member(role=)": (_membership_role, "add_member(role=…)"),
    "change_role": (_change_role, "change_role"),
    "get_member_role": (_member_role, "get_member_role"),
    "actor_id=None": (_no_actor, "actor_id=None"),
    "actor_id=None, removing": (_no_actor_removing, "actor_id=None"),
    "group_ids": (_invited_to_groups, "create_invitation(group_ids=…)"),
    "parent_id": (_parent, "create_group(parent_id=…)"),
    "plan": (_plan, "Organization.plan"),
    "plan, changed": (_plan_changed, "Organization.plan"),
    "TEAM, a scope": (_team_scope, "ScopeType.TEAM"),
    "TEAM, given": (_team_given, "ScopeType.TEAM"),
    "TEAM, checked": (_team_checked, "ScopeType.TEAM"),
}


@pytest.mark.parametrize("use", USES)
async def test_it_warns_the_caller(
    groups: GroupService[Any, Any], session: AsyncSession, use: str
) -> None:
    work, what = USES[use]

    going = re.escape(what) + r".* goes in NeoZen 0\.15: "
    with pytest.warns(DeprecationWarning, match=going) as w:
        await work(groups, session)

    assert {record.filename for record in w} == {__file__}
