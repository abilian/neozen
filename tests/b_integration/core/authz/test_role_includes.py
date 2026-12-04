"""Roles that include roles: `committer` holds what `collaborator` holds."""

from __future__ import annotations

import anyio
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.authz import (
    OWNER_ROLE,
    AuthorizationService,
    RoleIncluded,
    expand_roles,
    group_may_hold,
)
from neozen.core.authz.services import RoleService, own_permissions
from neozen.storage.sqlalchemy import RoleServiceFactory, role_service
from neozen.storage.sqlalchemy.models import Subject
from neozen.web.auth.permissions import holds_any_role
from tests.concurrency import at_once


@pytest.fixture
async def session(session_factory: async_sessionmaker[AsyncSession]):
    async with session_factory() as session:
        session.add(Subject(id="ann", email="ann@example.com"))
        await session.commit()
        yield session


@pytest.fixture
async def roles(session: AsyncSession) -> RoleService:
    service = role_service(session)
    await service.create_role("ticket", ["issue:create"])
    await service.create_role("collaborator", ["repo:push"], includes=["ticket"])
    await service.create_role("committer", ["repo:merge"], includes=["collaborator"])
    return service


def test_expand_roles_follows_inclusions() -> None:
    expanded = expand_roles({
        "a": (["x:read"], ["b"]),
        "b": (["y:read"], ["c"]),
        "c": (["z:read"], []),
    })

    assert expanded["a"].permissions == {"x:read", "y:read", "z:read"}
    assert expanded["a"].included == {"b", "c"}
    assert expanded["c"].included == frozenset()


@pytest.mark.parametrize(
    ("declared", "message"),
    [
        ({"a": ([], ["b"]), "b": ([], ["a"])}, "include one another: a > b > a"),
        ({"a": ([], ["a"])}, "include one another: a > a"),
        ({"a": ([], ["nope"])}, "'a' includes 'nope', which isn't a role"),
    ],
)
def test_expand_roles_refuses_cycles_and_unknown_roles(
    declared: dict, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        expand_roles(declared)


@pytest.mark.anyio
async def test_a_role_holds_what_it_includes(roles: RoleService) -> None:
    committer = await roles.get_role("committer")

    assert set(committer.get_permissions_list()) == {
        "repo:merge",
        "repo:push",
        "issue:create",
    }
    assert own_permissions(committer) == ["repo:merge"]


@pytest.mark.anyio
async def test_a_change_reaches_the_roles_that_include_it(roles: RoleService) -> None:
    await roles.update_role("ticket", permissions=["issue:create", "issue:comment"])

    committer = await roles.get_role("committer")
    assert "issue:comment" in committer.get_permissions_list()

    await roles.update_role("collaborator", includes=[])
    committer = await roles.get_role("committer")
    assert set(committer.get_permissions_list()) == {"repo:merge", "repo:push"}
    assert own_permissions(await roles.get_role("collaborator")) == ["repo:push"]


@pytest.mark.anyio
async def test_checks_and_guards_count_included_roles(
    roles: RoleService, session: AsyncSession
) -> None:
    await roles.assign_role("ann", "committer")
    await session.commit()
    authorization = AuthorizationService(roles)

    assert await authorization.has_permission("ann", "issue:create")
    held = await roles.get_subject_roles("ann")
    assert holds_any_role(held, None, ["ticket"])
    assert not holds_any_role(held, None, ["admin"])


@pytest.mark.anyio
async def test_a_cycle_or_an_unknown_role_writes_nothing(roles: RoleService) -> None:
    with pytest.raises(ValueError, match="include one another"):
        await roles.update_role("ticket", includes=["committer"])
    with pytest.raises(ValueError, match="isn't a role"):
        await roles.create_role("lead", ["repo:admin"], includes=["nope"])

    assert (await roles.get_role("ticket")).includes == ""
    assert "lead" not in {r.name for r in await roles.list_roles()}


@pytest.mark.anyio
async def test_the_owner_role_cant_be_included(roles: RoleService) -> None:
    await roles.ensure_builtin_roles()

    with pytest.raises(ValueError, match=OWNER_ROLE):
        await roles.create_role("boss", [], includes=[OWNER_ROLE])


@pytest.mark.anyio
async def test_an_included_role_cant_be_deleted(roles: RoleService) -> None:
    with pytest.raises(RoleIncluded, match="included by collaborator"):
        await roles.delete_role("ticket")


def test_a_group_cant_hold_a_role_that_includes_admin() -> None:
    assert group_may_hold("ops", ["user:*"])
    assert not group_may_hold("ops", ["user:*"], included=["admin"])


@pytest.mark.anyio
async def test_a_change_leaves_the_other_roles_as_they_were(
    roles: RoleService,
) -> None:
    await roles.create_role("plain", ["b:read", "a:read"])

    await roles.update_role("ticket", permissions=["issue:create", "issue:close"])

    assert (await roles.get_role("plain")).permissions == "b:read,a:read"
    ticket = await roles.get_role("ticket")
    assert ticket.permissions == "issue:create,issue:close"


@pytest.mark.anyio
async def test_has_role_counts_included_roles(
    roles: RoleService,
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    await roles.assign_role("ann", "committer")
    await session.commit()

    assert await RoleServiceFactory(session_factory).has_role("ann", "ticket")


@pytest.mark.anyio
async def test_a_role_made_during_a_revocation_holds_what_is_left(
    roles: RoleService,
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """The second change waits for the first, then reads it."""
    await session.commit()

    async def revoke() -> None:
        async with session_factory() as session:
            await role_service(session).update_role("collaborator", permissions=[])
            await anyio.sleep(0.3)
            await session.commit()

    async def include() -> None:
        await anyio.sleep(0.1)
        async with session_factory() as session:
            await role_service(session).create_role(
                "lead", [], includes=["collaborator"]
            )
            await session.commit()

    await at_once(revoke, include)

    async with session_factory() as session:
        lead = await role_service(session).get_role("lead")
    assert set(lead.get_permissions_list()) == {"issue:create"}
