"""Roles given to groups, in an organization or on a resource, as to people."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.core.authz import (
    AuthorizationService,
    GroupRoleError,
    PermissionDenied,
    RoleAssignmentNotFound,
    organization,
)
from neozen.core.organizations import APPLICATION, OrganizationService
from neozen.core.organizations.exceptions import ForeignGroupError, GroupNotFoundError
from neozen.storage.sqlalchemy.models import Group, GroupMembership, GroupRoleAssignment

from .conftest import P1, X1

pytestmark = pytest.mark.anyio


@pytest.fixture
async def groups(
    service: OrganizationService[Any, Any], session: AsyncSession, ids: dict[str, str]
) -> None:
    """The agency's juniors, where the guest is; the other's; a directory's."""
    session.add_all([
        Group(id="juniors", name="Juniors", organization_id=ids["agency"]),
        Group(id="theirs", name="Theirs", organization_id=ids["other"]),
        Group(id="directory", name="Staff", managed_by="scim"),
    ])
    await session.flush()
    session.add_all(
        GroupMembership(id=f"m-{group}", group_id=group, subject_id="guest")
        for group in ("juniors", "theirs", "directory")
    )
    await session.commit()
    del service


async def _guest_may(
    service: OrganizationService[Any, Any], permission: str, *scopes: Any
) -> bool:
    return await service.authorization.has_permission(
        "guest", permission, scopes=scopes
    )


async def _given(session: AsyncSession) -> set[tuple[str, str | None]]:
    rows = await session.execute(
        select(GroupRoleAssignment.group_id, GroupRoleAssignment.scope_id)
    )
    return {(group, scope) for group, scope in rows}


@pytest.mark.usefixtures("groups")
class TestGiving:
    async def test_an_owner_gives_a_role_in_the_organization_to_its_group(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        await service.grant_to_group(
            organization(agency), "juniors", "viewer", actor_id="ann"
        )

        assert await _guest_may(service, "project:read", organization(agency))
        assert not await _guest_may(service, "project:read")

    @pytest.mark.parametrize("group", ["theirs", "directory"])
    async def test_only_to_its_own_groups(
        self,
        service: OrganizationService[Any, Any],
        session: AsyncSession,
        agency: str,
        group: str,
    ) -> None:
        """Leaving the organization wouldn't take it."""
        with pytest.raises(ForeignGroupError):
            await service.grant_to_group(
                organization(agency), group, "viewer", actor_id="ann"
            )
        with pytest.raises(ForeignGroupError):
            await service.grant_to_group(
                P1, group, "viewer", actor_id="ann", within=[organization(agency)]
            )
        assert await _given(session) == set()

    async def test_on_a_resource_of_the_organization(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        """Bob edits in the agency, with access:grant there."""
        await service.grant_to_group(
            P1, "juniors", "viewer", actor_id="bob", within=[organization(agency)]
        )

        assert await _guest_may(service, "project:read", P1)
        assert not await _guest_may(service, "project:read", X1)

    async def test_a_resource_outside_organizations_takes_any_group(
        self, service: OrganizationService[Any, Any]
    ) -> None:
        await service.grant_to_group(X1, "directory", "viewer", actor_id=APPLICATION)

        assert await _guest_may(service, "project:read", X1)

    async def test_nobody_gives_more_than_they_hold(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        """Bob doesn't hold member:invite, which the manager has."""
        with pytest.raises(PermissionDenied):
            await service.grant_to_group(
                P1, "juniors", "manager", actor_id="bob", within=[organization(agency)]
            )

    async def test_what_one_holds_through_a_group_isnt_given_on(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        """The guest edits through the juniors: given on, it would outlast that."""
        await service.grant_to_group(
            organization(agency), "juniors", "editor", actor_id="ann"
        )
        assert await _guest_may(service, "access:grant", organization(agency))

        with pytest.raises(PermissionDenied):
            await service.grant(
                P1, "eve", "viewer", actor_id="guest", within=[organization(agency)]
            )

    async def test_what_a_group_cant_hold(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        await service.roles.create_role("root", ["*:*"])

        with pytest.raises(GroupRoleError):
            await service.grant_to_group(
                organization(agency), "juniors", "root", actor_id=APPLICATION
            )

    async def test_an_unknown_group(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        with pytest.raises(GroupNotFoundError):
            await service.grant_to_group(
                organization(agency), "nope", "viewer", actor_id="ann"
            )

    async def test_given_again_it_is_renewed_once(
        self,
        service: OrganizationService[Any, Any],
        session: AsyncSession,
        agency: str,
    ) -> None:
        for _ in range(2):
            await service.grant_to_group(
                organization(agency), "juniors", "viewer", actor_id="ann"
            )

        assert await _given(session) == {("juniors", agency)}


@pytest.mark.usefixtures("groups")
class TestTaking:
    @pytest.fixture
    async def given(
        self, service: OrganizationService[Any, Any], agency: str, groups: None
    ) -> None:
        del groups
        await service.grant_to_group(
            organization(agency), "juniors", "viewer", actor_id="ann"
        )
        await service.grant_to_group(
            P1, "juniors", "viewer", actor_id="ann", within=[organization(agency)]
        )

    @pytest.mark.usefixtures("given")
    async def test_revoking_takes_it_there_only(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        await service.revoke_from_group(
            organization(agency), "juniors", "viewer", actor_id="ann"
        )

        assert not await _guest_may(service, "project:read", organization(agency))
        assert await _guest_may(service, "project:read", P1)
        with pytest.raises(RoleAssignmentNotFound, match="group 'juniors'"):
            await service.revoke_from_group(
                organization(agency), "juniors", "viewer", actor_id="ann"
            )

    @pytest.mark.usefixtures("given")
    async def test_removing_the_resource_takes_it(
        self, service: OrganizationService[Any, Any], session: AsyncSession, agency: str
    ) -> None:
        await service.revoke_in(P1)

        assert await _given(session) == {("juniors", agency)}

    @pytest.mark.usefixtures("given")
    async def test_deleting_the_organization_takes_its_groups(
        self, service: OrganizationService[Any, Any], session: AsyncSession, agency: str
    ) -> None:
        """And their roles, on its resources too."""
        await service.delete(agency, actor_id="ann")
        await session.commit()

        assert await session.get(Group, "juniors") is None
        assert await _given(session) == set()


async def test_without_groups_it_says_so(
    service: OrganizationService[Any, Any], agency: str
) -> None:
    without = OrganizationService(
        service.organization_repository,
        service.membership_repository,
        AuthorizationService(service.roles),
        resources_in=service.resources_in,
    )

    with pytest.raises(TypeError, match="no groups"):
        await without.grant_to_group(
            organization(agency), "juniors", "viewer", actor_id="ann"
        )
