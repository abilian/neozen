"""An organization's groups: of its members, who leave them with it."""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.admin.services import AdminService
from neozen.core.groups import GroupService
from neozen.core.groups.service import GroupAlreadyExistsError, GroupError
from neozen.core.organizations import APPLICATION, OrganizationService
from neozen.core.organizations.exceptions import (
    NotAMemberError,
    OrganizationNotFoundError,
)
from neozen.storage.sqlalchemy.models import GroupMembership
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
)
from tests.conftest import USES_WHAT_GOES

pytestmark = pytest.mark.anyio


@pytest.fixture
def groups(
    session: AsyncSession, service: OrganizationService[Any, Any]
) -> GroupService[Any, Any]:
    return GroupService(
        GroupRepository(session=session),
        GroupMembershipRepository(session=session),
        organizations=service,
    )


async def _groups_of(session: AsyncSession, subject_id: str) -> set[str]:
    found = await session.scalars(
        select(GroupMembership.group_id).where(GroupMembership.subject_id == subject_id)
    )
    return set(found)


class TestCreating:
    async def test_a_name_is_taken_once_in_an_organization(
        self, groups: GroupService[Any, Any], ids: dict[str, str], agency: str
    ) -> None:
        """Two organizations both have their "Engineering"."""
        await groups.create_group("Engineering", organization_id=agency)
        await groups.create_group("Engineering", organization_id=ids["other"])
        await groups.create_group("Engineering")

        with pytest.raises(GroupAlreadyExistsError):
            await groups.create_group("Engineering", organization_id=agency)

    @USES_WHAT_GOES
    async def test_its_owner_belongs_to_it(
        self, groups: GroupService[Any, Any], agency: str
    ) -> None:
        created = await groups.create_group(
            "Juniors", organization_id=agency, owner_id="bob"
        )
        assert created.organization_id == agency

        with pytest.raises(NotAMemberError):
            await groups.create_group(
                "Seniors", organization_id=agency, owner_id="guest"
            )

    async def test_an_unknown_organization(
        self, groups: GroupService[Any, Any]
    ) -> None:
        with pytest.raises(OrganizationNotFoundError):
            await groups.create_group("Juniors", organization_id="nope")

    async def test_a_directorys_group_is_no_organizations(
        self, groups: GroupService[Any, Any], agency: str
    ) -> None:
        """Until ADR 005."""
        with pytest.raises(GroupError, match="no organization"):
            await groups.create_group(
                "Staff", organization_id=agency, managed_by="scim"
            )

    async def test_renamed_to_a_name_taken_there(
        self, groups: GroupService[Any, Any], agency: str
    ) -> None:
        await groups.create_group("Juniors", organization_id=agency)
        seniors = await groups.create_group("Seniors", organization_id=agency)

        with pytest.raises(GroupAlreadyExistsError):
            await groups.update_group(seniors.id, name="Juniors")

    async def test_without_organizations_it_says_so(
        self, session: AsyncSession, agency: str
    ) -> None:
        plain = GroupService(
            GroupRepository(session=session), GroupMembershipRepository(session=session)
        )

        with pytest.raises(TypeError, match="organizations="):
            await plain.create_group("Juniors", organization_id=agency)


class TestMembers:
    async def test_only_members_of_the_organization(
        self, groups: GroupService[Any, Any], session: AsyncSession, agency: str
    ) -> None:
        juniors = await groups.create_group("Juniors", organization_id=agency)

        await groups.add_member(juniors.id, "bob", actor_id=APPLICATION)
        with pytest.raises(NotAMemberError):
            await groups.add_member(juniors.id, "guest", actor_id=APPLICATION)

        assert await _groups_of(session, "bob") == {juniors.id}
        assert await _groups_of(session, "guest") == set()

    async def test_leaving_the_organization_leaves_its_groups(
        self,
        groups: GroupService[Any, Any],
        service: OrganizationService[Any, Any],
        session: AsyncSession,
        agency: str,
    ) -> None:
        """And no other: a group of no organization stays."""
        juniors = await groups.create_group("Juniors", organization_id=agency)
        readers = await groups.create_group("Readers")
        for group in (juniors, readers):
            await groups.add_member(group.id, "bob", actor_id=APPLICATION)

        await service.remove_member(agency, "bob", actor_id="ann")

        assert await _groups_of(session, "bob") == {readers.id}


class TestConsole:
    async def test_a_name_is_taken_once_in_an_organization(
        self, session: AsyncSession, ids: dict[str, str], agency: str
    ) -> None:
        """It checked none."""
        console = AdminService(session)
        await console.create_group("Engineering", organization_id=agency)
        await console.create_group("Engineering", organization_id=ids["other"])

        with pytest.raises(GroupAlreadyExistsError):
            await console.create_group("Engineering", organization_id=agency)
        with pytest.raises(OrganizationNotFoundError):
            await console.create_group("Engineering", organization_id="nope")

    async def test_only_members_of_the_organization(
        self, session: AsyncSession, agency: str
    ) -> None:
        console = AdminService(session)
        juniors = await console.create_group("Juniors", organization_id=agency)

        await console.add_group_member(juniors.id, "bob")
        with pytest.raises(NotAMemberError):
            await console.add_group_member(juniors.id, "guest")
