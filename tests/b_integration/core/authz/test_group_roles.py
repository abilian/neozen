"""Roles held through a group count, as the subject's own do, wherever read.

Every reader of roles answers the same for each case: the checks, the
listings, `scopes_granting`, Flask's `has_role` and the console's sign-in.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import anyio
import pytest
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from neozen.admin.auth import AdminRole, admin_for_subject, require_power_over_group
from neozen.admin.services import AdminService
from neozen.core.authz import (
    AuthorizationService,
    GroupRoleError,
    RoleService,
    Scope,
    ScopeType,
    organization,
    resource,
)
from neozen.core.utils import generate_id
from neozen.storage.sqlalchemy.factories import RoleServiceFactory, role_service
from neozen.storage.sqlalchemy.models import (
    Group,
    GroupMembership,
    GroupRoleAssignment,
    RoleAssignment,
    Subject,
)
from neozen.storage.sqlalchemy.repositories import (
    RoleAssignmentRepository,
    RoleRepository,
)
from tests.concurrency import at_once
from tests.conftest import RepositoryWrapper

pytestmark = pytest.mark.anyio

ANN = "ann"
SALES = "sales"
AGENCY = organization("agency")
PROJECT = resource("project", "42")
READ = "project:read"
_PAST = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
async def session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        session.add(Subject(id=ANN, email="ann@example.com"))
        session.add(Group(id=SALES, name="Sales"))
        await session.flush()
        session.add(GroupMembership(id="m1", group_id=SALES, subject_id=ANN))
        roles = role_service(session)
        await roles.ensure_builtin_roles()
        await roles.create_role("viewer", [READ])
        await session.commit()
        yield session


async def _role_id(session: AsyncSession, name: str) -> str:
    return (await role_service(session).get_role(name)).id


async def _to_group(
    session: AsyncSession,
    name: str,
    *,
    scope: Scope | None = None,
    group_id: str = SALES,
    expires_at: datetime | None = None,
) -> None:
    session.add(
        GroupRoleAssignment(
            id=generate_id(),
            group_id=group_id,
            role_id=await _role_id(session, name),
            scope_type=scope.type if scope else ScopeType.GLOBAL,
            scope_id=scope.id if scope else None,
            resource_type=scope.resource_type if scope else None,
            expires_at=expires_at,
        )
    )
    await session.commit()


async def _to_ann(session: AsyncSession, name: str) -> None:
    session.add(
        RoleAssignment(
            id=f"ann-{name}", subject_id=ANN, role_id=await _role_id(session, name)
        )
    )
    await session.commit()


# ----- One table of cases, against every reader -----


@dataclass(frozen=True)
class Case:
    """Ann's roles, and whether she may read in `scope` (everywhere: None)."""

    setup: Callable[[AsyncSession], Awaitable[None]]
    scope: Scope | None
    may: bool
    readers: frozenset[str] = field(default_factory=frozenset)


async def _nothing(_: AsyncSession) -> None:
    pass


async def _direct(session: AsyncSession) -> None:
    await _to_ann(session, "viewer")


async def _group(session: AsyncSession) -> None:
    await _to_group(session, "viewer")


async def _both(session: AsyncSession) -> None:
    await _direct(session)
    await _group(session)


async def _inactive_group(session: AsyncSession) -> None:
    await _group(session)
    group = await session.get_one(Group, SALES)
    group.is_active = False
    await session.commit()


async def _expired(session: AsyncSession) -> None:
    await _to_group(session, "viewer", expires_at=_PAST)


async def _not_a_member(session: AsyncSession) -> None:
    session.add(Group(id="other", name="Other"))
    await session.flush()
    await _to_group(session, "viewer", group_id="other")


async def _in_agency(session: AsyncSession) -> None:
    await _to_group(session, "viewer", scope=AGENCY)


async def _on_project(session: AsyncSession) -> None:
    await _to_group(session, "viewer", scope=PROJECT)


CASES = {
    "direct": Case(_direct, None, may=True),
    "group": Case(_group, None, may=True),
    "both": Case(_both, None, may=True),
    "inactive group": Case(_inactive_group, None, may=False),
    "expired": Case(_expired, None, may=False),
    "not a member": Case(_not_a_member, None, may=False),
    "none": Case(_nothing, None, may=False),
    "in the organization": Case(_in_agency, AGENCY, may=True),
    "in another organization": Case(_in_agency, organization("other"), may=False),
    "organization, read everywhere": Case(_in_agency, None, may=False),
    "on the resource": Case(_on_project, PROJECT, may=True),
    "on another type's 42": Case(_on_project, resource("document", "42"), may=False),
}

Reader = Callable[[AsyncSession, Scope | None], Awaitable[bool]]


async def _checked(session: AsyncSession, scope: Scope | None) -> bool:
    authorization = AuthorizationService(role_service(session))
    return await authorization.has_permission(
        ANN, READ, scopes=[scope] if scope else None
    )


async def _checked_by_type(session: AsyncSession, scope: Scope | None) -> bool:
    """With `scope_type` and `scope_id`, which take no resource type."""
    if scope is not None and scope.resource_type is not None:
        return await _checked(session, scope)
    authorization = AuthorizationService(role_service(session))
    return await authorization.has_permission(
        ANN,
        READ,
        scope_type=scope.type if scope else None,
        scope_id=scope.id if scope else None,
    )


async def _applying(session: AsyncSession, scope: Scope | None) -> bool:
    roles = await role_service(session).roles_applying(ANN, [scope] if scope else [])
    return any(role.has_permission(READ) for role in roles)


async def _granting(session: AsyncSession, scope: Scope | None) -> bool:
    granted = await role_service(session).scopes_granting(
        ANN, READ, resource_type=scope.resource_type if scope else None
    )
    if granted.everywhere:
        return True
    if scope is None:
        return False
    if scope.type == ScopeType.ORGANIZATION:
        return scope.id in granted.organizations
    return scope.id in granted.resources


READERS: dict[str, Reader] = {
    "has_permission(scopes=)": _checked,
    "has_permission(scope_type=)": _checked_by_type,
    "roles_applying": _applying,
    "scopes_granting": _granting,
}


@pytest.mark.parametrize("reader", READERS)
@pytest.mark.parametrize("case", CASES)
async def test_every_reader_agrees(
    session: AsyncSession, case: str, reader: str
) -> None:
    await CASES[case].setup(session)

    assert await READERS[reader](session, CASES[case].scope) is CASES[case].may


@pytest.mark.parametrize("case", [c for c in CASES if CASES[c].scope is None])
async def test_the_global_listings_agree(
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    case: str,
) -> None:
    """Flask's `has_role`, and the console's own listing of roles."""
    await CASES[case].setup(session)
    listed = await role_service(session).get_subject_roles(
        ANN, scope_type=ScopeType.GLOBAL
    )

    assert ("viewer" in {r.name for r in listed}) is CASES[case].may
    assert await RoleServiceFactory(session_factory).has_role(ANN, "viewer") is (
        CASES[case].may
    )


# ----- What a group can't hold -----


@pytest.fixture
async def console_role(session: AsyncSession) -> str:
    await role_service(session).create_role("console", ["user:read"])
    await role_service(session).create_role("root", ["*:*"])
    await session.commit()
    return "console"


@pytest.mark.parametrize(
    "name", ["superuser", "admin", "organization:owner", "root", "console"]
)
@pytest.mark.parametrize("scope", [None, AGENCY], ids=["global", "organization"])
async def test_a_group_holds_no_power_over_the_installation(
    session: AsyncSession, console_role: str, name: str, scope: Scope | None
) -> None:
    await _to_group(session, name, scope=scope)
    roles = RoleService(
        RoleRepository(session=session),
        RoleAssignmentRepository(session=session),
        withheld_from_groups=[console_role],
    )

    held = await roles.roles_applying(ANN, [AGENCY])

    assert held == []
    assert await roles.get_subject_roles(ANN) == []
    assert await roles.scopes_granting(ANN, "user:read") == await roles.scopes_granting(
        "nobody", "user:read"
    )


async def test_a_role_that_gains_everything_stops_counting(
    session: AsyncSession,
) -> None:
    """It was given to the group before: changing it gives nothing more."""
    roles = role_service(session)
    await roles.create_role("ops", ["user:read"])
    await _to_group(session, "ops")
    authorization = AuthorizationService(roles)
    assert await authorization.has_permission(ANN, "user:read")

    await roles.update_role("ops", permissions=["*:*"])
    await session.commit()

    assert not await authorization.has_permission(ANN, "user:read")


async def test_a_direct_role_isnt_held_back(
    session: AsyncSession, console_role: str
) -> None:
    await _to_ann(session, console_role)
    roles = RoleService(
        RoleRepository(session=session),
        RoleAssignmentRepository(session=session),
        withheld_from_groups=[console_role],
    )

    assert [r.name for r in await roles.get_subject_roles(ANN)] == [console_role]


@pytest.mark.parametrize(
    ("name", "through", "opens"),
    [
        ("console", "group", None),
        ("console", "direct", AdminRole.ADMIN),
        ("superuser", "group", None),
        ("viewer", "group", None),
    ],
)
async def test_the_console_opens_to_its_role_held_directly(
    session: AsyncSession,
    console_role: str,
    name: str,
    through: str,
    opens: AdminRole | None,
) -> None:
    if through == "group":
        await _to_group(session, name)
    else:
        await _to_ann(session, name)
    service = AdminService(session, require_role=console_role)
    ann = await session.get_one(Subject, ANN)

    admin = await admin_for_subject(service, ann, console_role)

    assert (admin and admin.role) == opens


# ----- Giving on -----


async def test_a_role_through_a_group_is_for_taking_not_giving(
    session: AsyncSession,
) -> None:
    """It ends when Ann leaves the group: given on, it would outlast that."""
    await _to_group(session, "viewer", scope=AGENCY)
    roles = role_service(session)

    to_take = await roles.roles_applying(ANN, [AGENCY])
    to_give = await roles.roles_applying(ANN, [AGENCY], lasting=True)

    assert [r.name for r in to_take] == ["viewer"]
    assert to_give == []


async def test_another_storage_finds_no_roles_of_groups(session: AsyncSession) -> None:
    """Without `get_held`, groups give nothing."""
    await _to_group(session, "viewer")
    sql = RoleAssignmentRepository(session=session)
    roles = RoleService(RoleRepository(session=session), RepositoryWrapper(sql))

    assert await roles.get_subject_roles(ANN) == []
    assert not await AuthorizationService(roles).has_permission(ANN, READ)


async def test_expired_roles_of_groups_are_listed_when_asked(
    session: AsyncSession,
) -> None:
    await _to_group(session, "viewer", expires_at=datetime.now(UTC) - timedelta(days=1))

    listed = await role_service(session).get_subject_roles(ANN, include_expired=True)

    assert [r.name for r in listed] == ["viewer"]


# ----- Given in the console -----


@pytest.mark.parametrize(
    "name", ["superuser", "admin", "organization:owner", "root", "console"]
)
async def test_the_console_refuses_them_to_a_group(
    session: AsyncSession, console_role: str, name: str
) -> None:
    service = AdminService(session, require_role=console_role)

    with pytest.raises(GroupRoleError, match=name):
        await service.assign_role_to_group(SALES, name)
    assert await service.get_group_roles(SALES) == []


async def test_the_console_renews_an_expired_role(session: AsyncSession) -> None:
    """What the migration expired, an administrator gives again."""
    await _to_group(session, "viewer", expires_at=_PAST)
    authorization = AuthorizationService(role_service(session))
    assert not await authorization.has_permission(ANN, READ)

    await AdminService(session).assign_role_to_group(SALES, "viewer")
    await session.commit()

    assert await authorization.has_permission(ANN, READ)
    [renewed] = await session.scalars(select(GroupRoleAssignment))
    assert renewed.expires_at is None


async def test_the_console_gives_a_role_to_a_directorys_group(
    session: AsyncSession,
) -> None:
    """It counts now: refusing it would leave a directory's groups without rights."""
    group = await session.get_one(Group, SALES)
    group.managed_by = "scim"
    await session.commit()

    await AdminService(session).assign_role_to_group(SALES, "viewer")
    await session.commit()

    assert await AuthorizationService(role_service(session)).has_permission(ANN, READ)


async def test_the_console_removes_the_global_one_only(session: AsyncSession) -> None:
    await _to_group(session, "viewer")
    await _to_group(session, "viewer", scope=AGENCY)

    await AdminService(session).remove_role_from_group(SALES, "viewer")
    await AdminService(session).remove_role_from_group(SALES, "viewer")  # gone: nothing
    await session.commit()

    [left] = await session.scalars(select(GroupRoleAssignment))
    assert (left.scope_type, left.scope_id) == (ScopeType.ORGANIZATION, AGENCY.id)


async def test_a_role_given_while_a_member_is_added_waits(
    session: AsyncSession, session_factory: async_sessionmaker[AsyncSession]
) -> None:
    """The check of the member read the group's roles: one given meanwhile
    would reach the member unchecked."""
    session.add(Subject(id="bob", email="bob@example.com"))
    await session.commit()
    checked = anyio.Event()
    done: list[str] = []

    async def add_bob() -> None:
        async with session_factory() as db:
            service = AdminService(db)
            await require_power_over_group(service, None, SALES)
            checked.set()
            await anyio.sleep(0.3)
            await service.add_group_member(SALES, "bob")
            await db.commit()
            done.append("added")

    async def give_a_role() -> None:
        await checked.wait()
        async with session_factory() as db:
            await AdminService(db).assign_role_to_group(SALES, "viewer")
            done.append("given")
            await db.commit()

    await at_once(add_bob, give_a_role)

    assert done == ["added", "given"]


@pytest.mark.parametrize("scopes", [None, [AGENCY, PROJECT]], ids=["global", "scoped"])
async def test_a_check_is_one_query(
    session: AsyncSession, async_engine: AsyncEngine, scopes: list[Scope] | None
) -> None:
    """Direct roles, the groups', and the roles themselves."""
    await _to_ann(session, "viewer")
    await _to_group(session, "viewer", scope=AGENCY)
    authorization = AuthorizationService(role_service(session))
    queries: list[str] = []
    event.listen(
        async_engine.sync_engine,
        "before_cursor_execute",
        lambda *args: queries.append(args[2]),
    )

    assert await authorization.has_permission(ANN, READ, scopes=scopes)
    assert len(queries) == 1
