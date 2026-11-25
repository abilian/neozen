"""Roles in an organization, or on a resource of the application's."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta, timezone
from functools import partial
from typing import Any

import pytest
from advanced_alchemy.exceptions import IntegrityError
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from neozen.core.authz import (
    AuthorizationService,
    GrantedScopes,
    PermissionDenied,
    RoleAssignmentNotFound,
    RoleService,
    Scope,
    ScopeType,
    SystemRoleError,
    organization,
    resource,
)
from neozen.core.utils import ensure_utc
from neozen.storage.sqlalchemy.models import RoleAssignment, Subject
from neozen.storage.sqlalchemy.repositories import (
    RoleAssignmentRepository,
    RoleRepository,
)
from tests.concurrency import at_once

pytestmark = pytest.mark.anyio

ANN = "ann"
PROJECT = resource("project", "42")
AGENCY = organization("agency")


class PlainRepository:
    """Another storage's: equality lookups, and no resource types.

    Its assignments have no `resource_type`, as a model from before them.
    """

    def __init__(self, repository: RoleAssignmentRepository) -> None:
        self._repository = repository
        self.model_type = repository.model_type
        self.create = repository.create
        self.update_obj = repository.update_obj
        self.delete = repository.delete
        self.get_one_by = repository.get_one_by
        self.count = repository.count
        self.exists = repository.exists

    async def get_many_by(self, **filters: Any) -> list[RoleAssignment]:
        assert "resource_type" not in filters
        return await self._repository.get_many_by(**filters)


@pytest.fixture
async def session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    async with session_factory() as session:
        session.add_all([Subject(id=ANN, email="ann@example.com")])
        await session.commit()
        yield session


@pytest.fixture(params=["SQL", "another storage"])
async def roles(request: pytest.FixtureRequest, session: AsyncSession) -> RoleService:
    assignments: Any = RoleAssignmentRepository(session=session)
    if request.param != "SQL":
        assignments = PlainRepository(assignments)
    service = RoleService(RoleRepository(session=session), assignments)
    await service.create_role("viewer", ["project:read"])
    await service.create_role("editor", ["project:read", "project:write"])
    return service


@pytest.fixture
def authorization(roles: RoleService) -> AuthorizationService:
    return AuthorizationService(roles)


async def _may(
    authorization: AuthorizationService,
    *scopes: Scope,
    permission: str = "project:read",
) -> bool:
    return await authorization.has_permission(ANN, permission, scopes=scopes)


class TestChecks:
    async def test_a_role_in_one_of_the_scopes_counts(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        await roles.assign_role(ANN, "viewer", scope=AGENCY)

        assert await _may(authorization, PROJECT, AGENCY)
        assert await _may(authorization, AGENCY, PROJECT)
        assert not await _may(
            authorization, PROJECT, AGENCY, permission="project:write"
        )
        assert not await _may(authorization, PROJECT)
        assert not await _may(authorization, PROJECT, organization("other"))
        assert not await _may(authorization)

    async def test_roles_add_up(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        await roles.assign_role(ANN, "viewer", scope=AGENCY)
        await roles.assign_role(ANN, "editor", scope=PROJECT)

        assert await _may(authorization, AGENCY, PROJECT, permission="project:write")
        assert not await _may(authorization, AGENCY, permission="project:write")

    async def test_a_global_role_counts_in_any(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        await roles.assign_role(ANN, "viewer")

        assert await _may(authorization, PROJECT, AGENCY)
        assert await _may(authorization)

    async def test_a_role_on_a_thing_of_another_type_doesnt_count(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        await roles.assign_role(ANN, "viewer", scope=resource("document", "42"))

        assert not await _may(authorization, PROJECT)
        # Nor in a check that says no type, nor as an organization's.
        assert not await authorization.has_permission(
            ANN, "project:read", scope_type=ScopeType.RESOURCE, scope_id="42"
        )
        assert not await _may(authorization, organization("42"))

    async def test_a_role_in_a_team_doesnt_count_in_an_organization(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        await roles.assign_role(
            ANN, "viewer", scope_type=ScopeType.TEAM, scope_id="agency"
        )

        assert not await _may(authorization, AGENCY)
        assert not await _may(authorization, Scope(ScopeType.RESOURCE, "agency"))
        assert await _may(authorization, Scope(ScopeType.TEAM, "agency"))

    async def test_a_role_without_a_type_counts_where_none_is_given(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        await roles.assign_role(
            ANN, "viewer", scope_type=ScopeType.RESOURCE, scope_id="42"
        )

        assert await authorization.has_permission(
            ANN, "project:read", scope_type=ScopeType.RESOURCE, scope_id="42"
        )
        assert await _may(authorization, Scope(ScopeType.RESOURCE, "42"))
        assert not await _may(authorization, PROJECT)

    async def test_an_expired_role_doesnt_count(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        yesterday = datetime.now(UTC) - timedelta(days=1)
        await roles.assign_role(ANN, "viewer", scope=AGENCY, expires_at=yesterday)

        assert not await _may(authorization, AGENCY)

    async def test_require_permission_takes_scopes(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        await roles.assign_role(ANN, "viewer", scope=AGENCY)

        await authorization.require_permission(ANN, "project:read", scopes=[AGENCY])
        with pytest.raises(PermissionDenied):
            await authorization.require_permission(
                ANN, "project:read", scopes=[PROJECT]
            )

    async def test_scopes_and_a_scope_type_dont_mix(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        with pytest.raises(ValueError, match="not both"):
            await authorization.has_permission(
                ANN, "a:b", scopes=[AGENCY], scope_type=ScopeType.TEAM, scope_id="t"
            )
        with pytest.raises(ValueError, match="not both"):
            await authorization.has_permission(
                ANN, "a:b", scopes=[], scope_type=ScopeType.GLOBAL
            )
        for change in (roles.assign_role, roles.revoke_role):
            with pytest.raises(ValueError, match="not both"):
                await change(ANN, "viewer", scope=AGENCY, scope_id="t")


class TestAssignments:
    async def test_held_once_in_each_scope(
        self, roles: RoleService, session: AsyncSession
    ) -> None:
        scopes = [AGENCY, organization("other"), PROJECT, resource("document", "42")]
        for scope in scopes * 2:
            await roles.assign_role(ANN, "viewer", scope=scope)

        held = (await session.scalars(select(RoleAssignment))).all()
        assert {(a.scope_type, a.scope_id, a.resource_type) for a in held} == {
            (scope.type, scope.id, scope.resource_type) for scope in scopes
        }
        assert len(held) == len(scopes)

    async def test_revoked_in_one_scope_only(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        for scope in (AGENCY, PROJECT, resource("document", "42")):
            await roles.assign_role(ANN, "viewer", scope=scope)

        await roles.revoke_role(ANN, "viewer", scope=PROJECT)

        assert not await _may(authorization, PROJECT)
        assert await _may(authorization, AGENCY)
        assert await _may(authorization, resource("document", "42"))
        with pytest.raises(RoleAssignmentNotFound):
            await roles.revoke_role(ANN, "viewer", scope=PROJECT)

    @pytest.mark.parametrize("name", ["superuser", "admin", "user"])
    async def test_a_system_role_stays_out_of_organizations(
        self, roles: RoleService, name: str
    ) -> None:
        await roles.ensure_builtin_roles()

        with pytest.raises(SystemRoleError, match=name):
            await roles.assign_role(ANN, name, scope=AGENCY)
        with pytest.raises(SystemRoleError, match=name):
            await roles.assign_role(
                ANN, name, scope_type=ScopeType.ORGANIZATION, scope_id="agency"
            )
        await roles.assign_role(ANN, name, scope=PROJECT)  # as before

    async def test_scoped_roles_open_nothing_global(self, roles: RoleService) -> None:
        await roles.assign_role(ANN, "editor", scope=AGENCY)
        await roles.assign_role(ANN, "editor", scope=PROJECT)

        assert await roles.get_subject_roles(ANN, scope_type=ScopeType.GLOBAL) == []


class TestListing:
    async def test_where_a_permission_is_granted(self, roles: RoleService) -> None:
        yesterday = datetime.now(UTC) - timedelta(days=1)
        await roles.create_role("guest", ["document:read"])
        await roles.assign_role(ANN, "viewer", scope=AGENCY)
        await roles.assign_role(ANN, "editor", scope=organization("other"))
        await roles.assign_role(ANN, "guest", scope=organization("third"))
        await roles.assign_role(
            ANN, "viewer", scope=organization("past"), expires_at=yesterday
        )
        await roles.assign_role(ANN, "viewer", scope=PROJECT)
        await roles.assign_role(ANN, "viewer", scope=resource("document", "7"))

        read = await roles.scopes_granting(ANN, "project:read", resource_type="project")
        write = await roles.scopes_granting(
            ANN, "project:write", resource_type="project"
        )

        assert read == GrantedScopes(
            organizations=frozenset({"agency", "other"}), resources=frozenset({"42"})
        )
        assert write == GrantedScopes(organizations=frozenset({"other"}))

    async def test_everywhere(self, roles: RoleService) -> None:
        await roles.create_role("root", ["*:*"])
        await roles.assign_role(ANN, "root")

        granted = await roles.scopes_granting(ANN, "project:read", resource_type="p")

        assert granted == GrantedScopes(everywhere=True)
        assert await roles.scopes_granting("nobody", "a:b") == GrantedScopes()

    async def test_it_agrees_with_the_check(
        self, roles: RoleService, authorization: AuthorizationService
    ) -> None:
        organizations, projects = ["agency", "other"], ["42", "7"]
        await roles.assign_role(ANN, "viewer", scope=AGENCY)
        await roles.assign_role(ANN, "viewer", scope=resource("project", "7"))

        granted = await roles.scopes_granting(
            ANN, "project:read", resource_type="project"
        )

        for owner in organizations:
            for project in projects:
                scopes = [resource("project", project), organization(owner)]
                assert await _may(authorization, *scopes) == (
                    owner in granted.organizations or project in granted.resources
                )


async def test_all_the_scopes_come_from_one_query(
    session: AsyncSession, async_engine: AsyncEngine
) -> None:
    roles = RoleService(
        RoleRepository(session=session), RoleAssignmentRepository(session=session)
    )
    await roles.create_role("viewer", ["project:read"])
    await roles.assign_role(ANN, "viewer", scope=AGENCY)
    await session.flush()
    queries: list[str] = []
    event.listen(
        async_engine.sync_engine,
        "before_cursor_execute",
        lambda *args: queries.append(args[2]),
    )

    allowed = await AuthorizationService(roles).has_permission(
        ANN,
        "project:read",
        scopes=[AGENCY, PROJECT, *(organization(f"o{n}") for n in range(20))],
    )

    assert allowed
    assert len([q for q in queries if "FROM role_assignments" in q]) == 1


async def test_two_identical_grants_at_once_leave_one(
    session: AsyncSession, session_factory: async_sessionmaker[AsyncSession]
) -> None:
    del session  # the subject is there
    async with session_factory() as db:
        roles = RoleService(
            RoleRepository(session=db), RoleAssignmentRepository(session=db)
        )
        await roles.create_role("viewer", ["project:read"])
        await db.commit()

    async def grant(scope: Scope | None, granted_by: str | None) -> None:
        async with session_factory() as db:
            service = RoleService(
                RoleRepository(session=db), RoleAssignmentRepository(session=db)
            )
            await service.assign_role(ANN, "viewer", scope=scope, granted_by=granted_by)
            await db.commit()

    await at_once(
        *(
            partial(grant, scope, granted_by)
            for scope in (None, AGENCY, PROJECT)
            for granted_by in (None, ANN, None, ANN)
        )
    )

    async with session_factory() as db:
        held = (await db.scalars(select(RoleAssignment))).all()
        assert sorted((a.scope_id or "", a.resource_type or "") for a in held) == [
            ("", ""),
            ("42", "project"),
            ("agency", ""),
        ]


async def test_the_loser_of_two_grants_renews_the_first(
    session: AsyncSession,
) -> None:
    """Its check passed before the other's assignment was there."""
    repository = RoleAssignmentRepository(session=session)
    roles = RoleService(RoleRepository(session=session), repository)
    role = await roles.create_role("viewer", ["project:read"])
    first = await roles.assign_role(ANN, "viewer", scope=PROJECT)
    later = datetime.now(UTC) + timedelta(days=1)

    second = await repository.create(
        id="second",
        subject_id=ANN,
        role_id=role.id,
        scope_type=ScopeType.RESOURCE,
        scope_id="42",
        resource_type="project",
        granted_by=ANN,
        granted_at=later,
        expires_at=later,
    )
    await session.commit()

    assert second.id == first.id
    assert second.granted_by == ANN
    assert second.expires_at is not None
    assert ensure_utc(second.expires_at) == later


async def test_another_refusal_of_the_database_is_raised(session: AsyncSession) -> None:
    roles = RoleService(
        RoleRepository(session=session), RoleAssignmentRepository(session=session)
    )
    await roles.create_role("viewer", ["project:read"])

    with pytest.raises(IntegrityError):
        await roles.assign_role("nobody", "viewer", scope=PROJECT)

    # The transaction goes on: the savepoint alone was undone.
    await roles.assign_role(ANN, "viewer", scope=PROJECT)


@pytest.mark.parametrize("scope", [None, PROJECT], ids=["everywhere", "a project"])
async def test_a_rollback_undoes_an_assignment(
    session: AsyncSession,
    session_factory: async_sessionmaker[AsyncSession],
    scope: Scope | None,
) -> None:
    """Even the first write of its transaction: on SQLite, its savepoint would
    otherwise be the transaction, and commit."""
    await RoleService(
        RoleRepository(session=session), RoleAssignmentRepository(session=session)
    ).create_role("viewer", ["project:read"])
    await session.commit()

    async with session_factory() as db:
        roles = RoleService(
            RoleRepository(session=db), RoleAssignmentRepository(session=db)
        )
        await roles.assign_role(ANN, "viewer", scope=scope)
        await db.rollback()

    assert list(await session.scalars(select(RoleAssignment))) == []


async def test_the_repository_renews_an_expired_one(session: AsyncSession) -> None:
    """What it isn't given is the model's default, not the expired one's."""
    repository = RoleAssignmentRepository(session=session)
    roles = RoleService(RoleRepository(session=session), repository)
    role = await roles.create_role("viewer", ["project:read"])
    expired = datetime.now(UTC) - timedelta(days=1)
    await roles.assign_role(ANN, "viewer", granted_by=ANN, expires_at=expired)

    again = await repository.create(id="again", subject_id=ANN, role_id=role.id)

    assert (again.granted_by, again.expires_at) == (None, None)
    assert [r.name for r in await roles.get_subject_roles(ANN)] == ["viewer"]


@pytest.mark.parametrize("hours", [-9, 9])
async def test_an_expiry_in_another_time_zone(
    roles: RoleService, session: AsyncSession, hours: int
) -> None:
    there = datetime.now(timezone(timedelta(hours=hours)))
    await roles.assign_role(
        ANN, "viewer", scope=PROJECT, expires_at=there - timedelta(hours=1)
    )
    await roles.assign_role(
        ANN, "editor", scope=PROJECT, expires_at=there + timedelta(hours=1)
    )
    await session.commit()
    session.expire_all()

    held = await roles.roles_applying(ANN, [PROJECT])
    assert [role.name for role in held] == ["editor"]
    assert await roles.roles_applying(ANN, [PROJECT], lasting=True) == []


async def test_an_id_without_its_type_isnt_everywhere(
    roles: RoleService, authorization: AuthorizationService
) -> None:
    with pytest.raises(ValueError, match="scope_type"):
        await roles.assign_role(ANN, "viewer", scope_id="agency")
    assert not await _may(authorization)


async def test_one_stored_before_that_was_refused_can_be_taken(
    roles: RoleService, authorization: AuthorizationService
) -> None:
    viewer = await roles.get_role("viewer")
    await roles.role_assignment_repository.create(
        id="before", subject_id=ANN, role_id=viewer.id, scope_id="agency"
    )
    await roles.revoke_role(ANN, "viewer", scope_id="agency")
    assert not await _may(authorization)
