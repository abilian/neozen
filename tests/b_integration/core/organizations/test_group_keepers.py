"""Someone in charge of one group: `group:manage`, on the group."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.admin.services import AdminService
from neozen.core.authz import PermissionDenied, organization
from neozen.core.authz.models import group_scope
from neozen.core.groups import GroupService
from neozen.core.groups.service import InsufficientPermissionsError
from neozen.core.organizations import APPLICATION, OrganizationService
from neozen.core.organizations.exceptions import KeptGroupError
from neozen.core.organizations.models import Grant, Invited
from neozen.storage.sqlalchemy.models import Group
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
)

pytestmark = pytest.mark.anyio


@pytest.fixture
async def juniors(
    session: AsyncSession, service: OrganizationService[Any, Any], agency: str
) -> str:
    """The agency's juniors view its projects. The guest has joined the agency."""
    await service.roles.create_role("keeper", ["group:manage"])
    await service.add_member(agency, "guest", actor_id="ann")
    session.add(Group(id="juniors", name="Juniors", organization_id=agency))
    await session.flush()
    await service.roles.assign_role_to_group(
        "juniors", "viewer", scope=organization(agency)
    )
    await session.commit()
    return "juniors"


@pytest.fixture
def groups(
    session: AsyncSession, service: OrganizationService[Any, Any]
) -> GroupService[Any, Any]:
    return GroupService(
        GroupRepository(session=session),
        GroupMembershipRepository(session=session),
        organizations=service,
    )


async def _put_bob_in_charge(
    service: OrganizationService[Any, Any], agency: str
) -> None:
    await service.grant(
        group_scope("juniors"),
        "bob",
        "keeper",
        actor_id="ann",
        within=[organization(agency)],
    )


@pytest.mark.usefixtures("juniors")
class TestInCharge:
    async def test_they_choose_the_members(
        self,
        service: OrganizationService[Any, Any],
        groups: GroupService[Any, Any],
        agency: str,
    ) -> None:
        """Bob needn't be an admin of the group, nor hold its roles."""
        await _put_bob_in_charge(service, agency)

        await groups.add_member("juniors", "guest", actor_id="bob")
        await groups.remove_member("juniors", "guest", actor_id="bob")

    async def test_nobody_else_does(self, groups: GroupService[Any, Any]) -> None:
        with pytest.raises(InsufficientPermissionsError):
            await groups.add_member("juniors", "bob", actor_id="guest")

    async def test_not_in_charge_of_another_group(
        self,
        service: OrganizationService[Any, Any],
        groups: GroupService[Any, Any],
        agency: str,
    ) -> None:
        await _put_bob_in_charge(service, agency)
        other = await groups.create_group("Seniors", organization_id=agency)

        with pytest.raises(InsufficientPermissionsError):
            await groups.add_member(other.id, "guest", actor_id="bob")


@pytest.mark.usefixtures("juniors")
class TestPuttingInCharge:
    async def test_takes_what_the_groups_roles_give(
        self,
        service: OrganizationService[Any, Any],
        session: AsyncSession,
        agency: str,
    ) -> None:
        """Ann owns the agency, where the juniors view; not a role elsewhere."""
        await service.roles.create_role("auditor", ["report:read"])
        await service.roles.assign_role_to_group("juniors", "auditor")
        await session.commit()

        with pytest.raises(PermissionDenied, match="report:read"):
            await _put_bob_in_charge(service, agency)

    async def test_a_role_without_group_manage_isnt_checked_so(
        self, service: OrganizationService[Any, Any], agency: str
    ) -> None:
        await service.roles.create_role("auditor", ["report:read"])
        await service.roles.assign_role_to_group("juniors", "auditor")

        await service.grant(
            group_scope("juniors"),
            "bob",
            "viewer",
            actor_id="ann",
            within=[organization(agency)],
        )

    async def test_an_invitation_takes_them_too(
        self,
        service: OrganizationService[Any, Any],
        session: AsyncSession,
        agency: str,
    ) -> None:
        await service.roles.create_role("auditor", ["report:read"])
        await service.roles.assign_role_to_group("juniors", "auditor")
        await session.commit()
        invited = Invited(
            organization_id=agency,
            grants=frozenset([Grant("keeper", group_scope("juniors"))]),
        )

        with pytest.raises(PermissionDenied, match="report:read"):
            await service.require_power_to_invite(invited, actor_id="ann")

    async def test_nobody_is_in_charge_of_a_directorys_group(
        self, service: OrganizationService[Any, Any], session: AsyncSession
    ) -> None:
        session.add(Group(id="staff", name="Staff", managed_by="scim"))
        await session.flush()

        with pytest.raises(KeptGroupError, match="scim keeps it"):
            await service.grant(
                group_scope("staff"), "bob", "keeper", actor_id=APPLICATION
            )

    async def test_the_console_names_them(
        self,
        service: OrganizationService[Any, Any],
        session: AsyncSession,
        agency: str,
    ) -> None:
        await _put_bob_in_charge(service, agency)
        await session.commit()

        keepers = await AdminService(session).get_group_keepers("juniors")

        assert [s.id for s in keepers] == ["bob"]
