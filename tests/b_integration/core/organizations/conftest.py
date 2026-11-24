"""An application with two organizations, its projects and its people."""

from __future__ import annotations

from collections.abc import AsyncIterator, Collection
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neozen.core.authz import Scope, resource
from neozen.core.organizations import OrganizationService
from neozen.storage.sqlalchemy import organization_service
from neozen.storage.sqlalchemy.models import RoleAssignment, Subject

Sessions = async_sessionmaker[AsyncSession]
PEOPLE = ("ann", "bob", "eve", "guest", "root")
# The application's rows: which organization each project is of.
PROJECTS = {"p1": "agency", "p2": "agency", "x1": "other"}
P1, P2, X1 = (resource("project", p) for p in PROJECTS)


class Application:
    """What an application tells NeoZen of its resources, and what it's asked."""

    def __init__(self, ids: dict[str, str]) -> None:
        self.ids = ids
        self.asked: list[set[Scope]] = []
        self.fails = False

    async def __call__(
        self, organization_id: str, held: Collection[Scope]
    ) -> Collection[Scope]:
        self.asked.append(set(held))
        if self.fails:
            msg = "the application is down"
            raise RuntimeError(msg)
        its = [p for p, o in PROJECTS.items() if self.ids.get(o) == organization_id]
        return [resource("project", p) for p in its]


@pytest.fixture
async def session(session_factory: Sessions) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        session.add_all(Subject(id=p, email=f"{p}@example.com") for p in PEOPLE)
        await session.commit()
        yield session


@pytest.fixture
def ids() -> dict[str, str]:
    return {}


@pytest.fixture
def application(ids: dict[str, str]) -> Application:
    return Application(ids)


@pytest.fixture
async def service(
    session: AsyncSession, application: Application, ids: dict[str, str]
) -> OrganizationService[Any, Any]:
    """Ann owns the agency, where Bob edits; Eve owns another."""
    service = organization_service(session, resources_in=application)
    roles = service.roles
    await roles.ensure_builtin_roles(owner_permissions=["project:*"])
    await roles.create_role("viewer", ["project:read"])
    await roles.create_role(
        "editor", ["project:read", "project:write", "access:grant", "access:revoke"]
    )
    await roles.create_role(
        "manager", ["project:read", "member:invite", "member:remove"]
    )
    for name, owner in (("agency", "ann"), ("other", "eve")):
        created = await service.create(name.title(), name, owner_id=owner)
        ids[name] = created.id
    await service.add_member(ids["agency"], "bob", actor_id="ann", roles=["editor"])
    await session.commit()
    return service


@pytest.fixture
def agency(service: OrganizationService[Any, Any], ids: dict[str, str]) -> str:
    del service
    return ids["agency"]


async def roles_held(
    session: AsyncSession, subject_id: str
) -> set[tuple[str, str | None]]:
    """What someone holds: (scope type, scope id)."""
    found = await session.execute(
        select(RoleAssignment.scope_type, RoleAssignment.scope_id).where(
            RoleAssignment.subject_id == subject_id
        )
    )
    return {(str(kind), scope_id) for kind, scope_id in found}


async def members_of(service: OrganizationService[Any, Any], org: str) -> set[str]:
    return {m.subject_id for m in await service.members(org)}
