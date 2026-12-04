"""Advanced-Alchemy repositories for NeoZen models."""

from __future__ import annotations

import typing
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from itertools import batched

import sqlalchemy
from advanced_alchemy.base import ModelProtocol
from advanced_alchemy.exceptions import IntegrityError, NotFoundError
from advanced_alchemy.filters import LimitOffset, OrderBy
from advanced_alchemy.repository import SQLAlchemyAsyncRepository
from sqlalchemy.orm import QueryableAttribute, class_mapper
from sqlalchemy.orm.attributes import set_committed_value

from neozen.core.authz.models import HeldRole, Role as AuthzRole, ScopeType
from neozen.core.groups.invitations import InvitationStatus
from neozen.core.groups.models import MembersChange
from neozen.core.utils import generate_id
from neozen.storage.base import DoesNotExist
from neozen.storage.sqlalchemy.models import (
    ApiToken,
    BackupCode,
    EmailChangeToken,
    EmailVerificationToken,
    Group,
    GroupMembership,
    GroupRoleAssignment,
    Invitation,
    InvitationGrant,
    OAuthState,
    Organization,
    OrganizationMembership,
    PasswordHistory,
    Role,
    RoleAssignment,
    Session,
    SocialAccount,
    Subject,
    WebAuthnChallenge,
    WebAuthnCredential,
    permissions_list,
)

if typing.TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Collection

    from sqlalchemy.engine import CursorResult
    from sqlalchemy.ext.asyncio import AsyncSession, async_scoped_session

    from neozen.core.authz.models import Scope

    type _Session = AsyncSession | async_scoped_session[AsyncSession]

# The most ids in one query: databases limit a statement's parameters.
MAX_IDS = 10_000
# A row read before is read again: another transaction may have changed it.
_AS_NOW = {"populate_existing": True}
# What makes a role assignment the same one, but for its holder.
_PLACE = ("role_id", "scope_type", "scope_id", "resource_type")


@asynccontextmanager
async def savepoint(session: _Session) -> AsyncGenerator[None]:
    """Undo what fails in it, and nothing else of the transaction.

    On SQLite, Python's driver begins a transaction before a write, and not
    before a savepoint, which would then be the transaction: releasing it
    commits.
    """
    await begin_on_sqlite(session)
    async with session.begin_nested():
        yield


async def begin_on_sqlite(session: _Session) -> None:
    """Begin a transaction on SQLite, where others then wait to write: with a
    write that changes nothing, as it has no SELECT FOR UPDATE."""
    if session.get_bind(RoleAssignment).dialect.name == "sqlite":
        await session.execute(
            sqlalchemy
            .update(RoleAssignment)
            .where(sqlalchemy.false())
            .values(id=RoleAssignment.id)
            .execution_options(synchronize_session=False)
        )


class NeoZenRepository[Model: ModelProtocol](SQLAlchemyAsyncRepository[Model]):
    """Base repository for NeoZen with our expected interface.

    Wraps Advanced-Alchemy's repository and provides the interface
    expected by NeoZen services.
    """

    async def get_one_by(self, **filters: typing.Any) -> Model:
        """Get one model by filters, raises DoesNotExist if not found."""
        try:
            return await self.get_one(**filters)
        except NotFoundError as e:
            raise DoesNotExist from e

    async def get_many_by(
        self,
        *,
        offset: int = 0,
        limit: int | None = None,
        **filters: typing.Any,
    ) -> list[Model]:
        """Get multiple models by filters; ``limit=None`` returns every match.

        In primary key order: pages neither repeat nor skip rows.
        """
        mapper = class_mapper(self.model_type)
        order = [
            OrderBy(field_name=mapper.get_property_by_column(column).key)
            for column in mapper.primary_key
        ]
        if limit is None:
            return list(await self.get_many(*order, **filters))[offset:]
        pagination = LimitOffset(limit=limit, offset=offset)
        return list(await self.get_many(*order, pagination, **filters))

    async def create(self, **data: typing.Any) -> Model:
        """Create a new model instance."""
        obj = self.model_type(**data)
        return await self.add(obj)

    async def update_obj(self, obj: Model, **data: typing.Any) -> Model:
        """Update an existing model instance."""
        for key, value in data.items():
            setattr(obj, key, value)
        return await self.update(obj)

    async def claim(self, obj: Model, field: str, value: typing.Any) -> bool:
        """Set `field` if it is still NULL; see `ClaimingRepositoryProtocol.claim`."""
        column = getattr(self.model_type, field)
        statement = (
            sqlalchemy
            .update(self.model_type)
            .where(*self._primary_key_is(obj), column.is_(None))
            .values({field: value})
            .execution_options(synchronize_session=False)
        )
        # The row count, not RETURNING: MariaDB has no UPDATE ... RETURNING.
        result = typing.cast(
            "CursorResult[typing.Any]", await self.session.execute(statement)
        )
        if result.rowcount != 1:
            return False
        set_committed_value(obj, field, value)
        return True

    async def swap(
        self, obj: Model, field: str, expected: typing.Any, value: typing.Any
    ) -> bool:
        """Set `field` if it still holds `expected`; see
        `ClaimingRepositoryProtocol.swap`."""
        column = getattr(self.model_type, field)
        statement = (
            sqlalchemy
            .update(self.model_type)
            .where(*self._primary_key_is(obj), column == expected)
            .values({field: value})
            .execution_options(synchronize_session=False)
        )
        result = typing.cast(
            "CursorResult[typing.Any]", await self.session.execute(statement)
        )
        if result.rowcount != 1:
            return False
        set_committed_value(obj, field, value)
        return True

    async def advance(self, obj: Model, field: str, value: typing.Any) -> bool:
        """Set `field` if NULL or lower, in one conditional update; whether
        this call did (the TOTP factor's `advance`)."""
        column = getattr(self.model_type, field)
        statement = (
            sqlalchemy
            .update(self.model_type)
            .where(
                *self._primary_key_is(obj),
                sqlalchemy.or_(column.is_(None), column < value),
            )
            .values({field: value})
            .execution_options(synchronize_session=False)
        )
        result = typing.cast(
            "CursorResult[typing.Any]", await self.session.execute(statement)
        )
        if result.rowcount != 1:
            return False
        set_committed_value(obj, field, value)
        return True

    def _primary_key_is(self, obj: Model) -> list[typing.Any]:
        mapper = class_mapper(self.model_type)
        return [
            column == getattr(obj, mapper.get_property_by_column(column).key)
            for column in mapper.primary_key
        ]

    async def delete(self, obj: Model) -> None:  # type: ignore[override]  # ty: ignore[incompatible-method-override]
        """Delete a model instance, whatever its primary key.

        Raises DoesNotExist if the row was already gone, e.g. deleted by a
        concurrent transaction.
        """
        statement = (
            sqlalchemy
            .delete(self.model_type)
            .where(*self._primary_key_is(obj))
            .execution_options(synchronize_session=False)
        )
        # The row count, not RETURNING: MySQL has no DELETE ... RETURNING.
        result = typing.cast(
            "CursorResult[typing.Any]", await self.session.execute(statement)
        )
        if result.rowcount != 1:
            raise DoesNotExist
        if obj in self.session:  # it may come from another session
            self.session.expunge(obj)


class SubjectRepository(NeoZenRepository[Subject]):
    """Repository for Subject model.

    `get_one_by` reads the row as stored now, not as this session first read
    it: a sign-in that lost its rehash to another one looks again.
    """

    model_type = Subject

    async def get_one_by(self, **filters: typing.Any) -> Subject:
        return await super().get_one_by(execution_options=_AS_NOW, **filters)


class ApiTokenRepository(NeoZenRepository[ApiToken]):
    """Repository for personal API tokens."""

    model_type = ApiToken


class SessionRepository(NeoZenRepository[Session]):
    """Repository for Session model."""

    model_type = Session
    id_attribute = "token_hash"


class EmailVerificationTokenRepository(NeoZenRepository[EmailVerificationToken]):
    """Repository for EmailVerificationToken model."""

    model_type = EmailVerificationToken
    id_attribute = "token_hash"


class EmailChangeTokenRepository(NeoZenRepository[EmailChangeToken]):
    """Repository for EmailChangeToken model."""

    model_type = EmailChangeToken
    id_attribute = "token_hash"


class RoleRepository(NeoZenRepository[Role]):
    """Repository for Role model."""

    model_type = Role

    async def lock_all(self) -> None:
        """An update, since SQLite has no SELECT FOR UPDATE. It changes
        nothing: without a value of its own, `updated_at` would move."""
        await self.session.execute(
            sqlalchemy
            .update(Role)
            .values(updated_at=Role.updated_at)
            .execution_options(synchronize_session=False)
        )


class _HeldOnceRepository[Model: ModelProtocol](NeoZenRepository[Model]):
    """Assignments of roles, each held once in a scope by its `holder`."""

    holder: typing.ClassVar[str]

    async def create(self, **data: typing.Any) -> Model:
        """Assign a role, held once in a scope: if another transaction has just
        assigned it, this assignment renews that one."""
        # What the model would default, for the terms to be this one's.
        data = {
            "scope_type": ScopeType.GLOBAL,
            "granted_by": None,
            "granted_at": datetime.now(UTC),
            "expires_at": None,
            **data,
        }
        try:
            async with savepoint(self.session):
                return await super().create(**data)
        except IntegrityError:
            same = (self.holder, *_PLACE)
            place: dict[str, typing.Any] = {name: data.get(name) for name in same}
            held = await self.get_many_by(**place)
            if not held:  # it wasn't that constraint
                raise
            terms = {name: data[name] for name in data.keys() - {"id", *same}}
            return await self.update_obj(held[0], **terms)


class RoleAssignmentRepository(_HeldOnceRepository[RoleAssignment]):
    """Repository for RoleAssignment model."""

    model_type = RoleAssignment
    holder = "subject_id"

    async def get_in_scopes(
        self, subject_id: str, scopes: Collection[Scope]
    ) -> list[RoleAssignment]:
        """The subject's global assignments, and those in any of the scopes."""
        statement = sqlalchemy.select(RoleAssignment).where(
            RoleAssignment.subject_id == subject_id,
            sqlalchemy.or_(
                RoleAssignment.scope_type == ScopeType.GLOBAL,
                *(
                    sqlalchemy.and_(
                        RoleAssignment.scope_type == scope.type,
                        RoleAssignment.scope_id == scope.id,
                        RoleAssignment.resource_type == scope.resource_type,
                    )
                    for scope in scopes
                ),
            ),
        )
        return list(await self.session.scalars(statement))

    async def get_held(
        self, subject_id: str, scopes: Collection[Scope] | None = None
    ) -> list[HeldRole]:
        """The subject's roles and its active groups', with the roles
        themselves, in one query: all of them, or what is global or in one
        of the scopes."""
        own = (
            _held(RoleAssignment, sqlalchemy.null())
            .where(RoleAssignment.subject_id == subject_id)
            .where(*_placed(RoleAssignment, scopes))
        )
        through_groups = (
            _held(GroupRoleAssignment, GroupRoleAssignment.group_id)
            .join(Group, Group.id == GroupRoleAssignment.group_id)
            .join(GroupMembership, GroupMembership.group_id == Group.id)
            .where(GroupMembership.subject_id == subject_id, Group.is_active.is_(True))
            .where(*_placed(GroupRoleAssignment, scopes))
        )
        rows = await self.session.execute(sqlalchemy.union_all(own, through_groups))
        return [
            HeldRole(
                role=AuthzRole(
                    id=row.id,
                    name=row.name,
                    permissions=frozenset(permissions_list(row.permissions)),
                    description=row.description,
                    is_system=row.is_system,
                    created_at=row.created_at,
                    includes=frozenset(permissions_list(row.included)),
                ),
                scope_type=row.scope_type,
                scope_id=row.scope_id,
                resource_type=row.resource_type,
                expires_at=row.expires_at,
                group_id=row.group_id,
            )
            for row in rows
        ]


def _held(
    assignments: type[RoleAssignment | GroupRoleAssignment],
    group_id: sqlalchemy.ColumnElement[typing.Any] | QueryableAttribute[str],
) -> sqlalchemy.Select[*tuple[typing.Any, ...]]:
    """The columns of a `HeldRole`, from one kind of assignment."""
    return (
        sqlalchemy
        .select(
            Role.id,
            Role.name,
            Role.permissions,
            Role.description,
            Role.is_system,
            Role.created_at,
            Role.included,
            assignments.scope_type,
            assignments.scope_id,
            assignments.resource_type,
            assignments.expires_at,
            sqlalchemy.cast(group_id, sqlalchemy.String(64)).label("group_id"),
        )
        .select_from(assignments)
        .join(Role, Role.id == assignments.role_id)
    )


def _placed(
    assignments: type[RoleAssignment | GroupRoleAssignment],
    scopes: Collection[Scope] | None,
) -> list[sqlalchemy.ColumnElement[bool]]:
    """Global, or in one of the scopes; anywhere without them."""
    if scopes is None:
        return []
    return [
        sqlalchemy.or_(
            assignments.scope_type == ScopeType.GLOBAL,
            *(
                sqlalchemy.and_(
                    assignments.scope_type == scope.type,
                    assignments.scope_id == scope.id,
                    assignments.resource_type == scope.resource_type,
                )
                for scope in scopes
            ),
        )
    ]


class PasswordHistoryRepository(NeoZenRepository[PasswordHistory]):
    """Repository for PasswordHistory model."""

    model_type = PasswordHistory


class BackupCodeRepository(NeoZenRepository[BackupCode]):
    """Repository for BackupCode model."""

    model_type = BackupCode


class SocialAccountRepository(NeoZenRepository[SocialAccount]):
    """Repository for SocialAccount model."""

    model_type = SocialAccount


class OAuthStateRepository(NeoZenRepository[OAuthState]):
    """Repository for OAuthState model."""

    model_type = OAuthState
    id_attribute = "state"


class WebAuthnCredentialRepository(NeoZenRepository[WebAuthnCredential]):
    """Repository for WebAuthnCredential model."""

    model_type = WebAuthnCredential


class WebAuthnChallengeRepository(NeoZenRepository[WebAuthnChallenge]):
    """Repository for WebAuthnChallenge model."""

    model_type = WebAuthnChallenge


class GroupRepository(NeoZenRepository[Group]):
    """Groups; implements `neozen.core.groups.GroupRepository`."""

    model_type = Group

    async def get_by_id(self, group_id: str) -> Group | None:
        return await self.get_one_or_none(id=group_id)

    async def get_by_name(
        self,
        name: str,
        managed_by: str | None = None,
        organization_id: str | None = None,
    ) -> Group | None:
        """The first of that name, keeper and organization (there may be
        several, from before names were checked there)."""
        found = await self.get_many_by(
            name=name, managed_by=managed_by, organization_id=organization_id, limit=1
        )
        return found[0] if found else None

    async def list_all(self) -> list[Group]:
        return await self.get_many_by()

    async def lock(self, group_id: str) -> bool:
        """An update, as `OrganizationRepository.lock`: it changes nothing."""
        result = typing.cast(
            "CursorResult[typing.Any]",
            await self.session.execute(
                sqlalchemy
                .update(Group)
                .where(Group.id == group_id)
                .values(updated_at=Group.updated_at)
                .execution_options(synchronize_session=False)
            ),
        )
        return result.rowcount == 1


class GroupMembershipRepository(NeoZenRepository[GroupMembership]):
    """Memberships; implements `neozen.core.groups.GroupMembershipRepository`."""

    model_type = GroupMembership

    async def get_membership(
        self, group_id: str, subject_id: str
    ) -> GroupMembership | None:
        return await self.get_one_or_none(group_id=group_id, subject_id=subject_id)

    async def list_for_group(self, group_id: str) -> list[GroupMembership]:
        return await self.get_many_by(group_id=group_id)

    async def list_for_subject(self, subject_id: str) -> list[GroupMembership]:
        return await self.get_many_by(subject_id=subject_id)

    async def leave_groups_of(self, organization_id: str, subject_id: str) -> None:
        """Implements `neozen.core.organizations.GroupsOfOrganizations`."""
        await self.session.execute(
            sqlalchemy
            .delete(GroupMembership)
            .where(
                GroupMembership.subject_id == subject_id,
                GroupMembership.group_id.in_(
                    sqlalchemy.select(Group.id).where(
                        Group.organization_id == organization_id
                    )
                ),
            )
            .execution_options(synchronize_session=False)
        )

    async def change_members(
        self, group_id: str, *, add: Collection[str], remove: Collection[str]
    ) -> MembersChange:
        members = await self._locked_members(group_id)
        removed = frozenset(remove)
        return await self._change(
            group_id,
            MembersChange(
                came=frozenset(add) - removed - members, left=removed & members
            ),
        )

    async def set_members(
        self, group_id: str, subject_ids: Collection[str]
    ) -> MembersChange:
        members = await self._locked_members(group_id)
        wanted = frozenset(subject_ids)
        return await self._change(
            group_id, MembersChange(came=wanted - members, left=members - wanted)
        )

    async def active_groups(
        self, subject_ids: Collection[str]
    ) -> dict[str, frozenset[str]]:
        found: dict[str, set[str]] = {}
        for ids in batched(subject_ids, MAX_IDS):
            statement = (
                sqlalchemy
                .select(Subject.id, Group.id)
                .outerjoin(GroupMembership, GroupMembership.subject_id == Subject.id)
                .outerjoin(
                    Group,
                    sqlalchemy.and_(
                        Group.id == GroupMembership.group_id, Group.is_active.is_(True)
                    ),
                )
                .where(Subject.id.in_(ids), Subject.is_active.is_(True))
            )
            for subject_id, group_id in await self.session.execute(statement):
                groups = found.setdefault(subject_id, set())
                if group_id is not None:
                    groups.add(group_id)
        return {subject_id: frozenset(groups) for subject_id, groups in found.items()}

    async def _locked_members(self, group_id: str) -> frozenset[str]:
        """A group's members, until the end of the transaction: the update
        makes another change of them wait (SQLite has no SELECT FOR UPDATE)."""
        locked = typing.cast(
            "CursorResult[typing.Any]",
            await self.session.execute(
                sqlalchemy
                .update(Group)
                .where(Group.id == group_id)
                .values(updated_at=datetime.now(UTC))
                .execution_options(synchronize_session=False)
            ),
        )
        if locked.rowcount != 1:
            raise DoesNotExist
        members = await self.session.scalars(
            sqlalchemy.select(GroupMembership.subject_id).where(
                GroupMembership.group_id == group_id
            )
        )
        return frozenset(members)

    async def _change(self, group_id: str, change: MembersChange) -> MembersChange:
        if change.came:
            await self.session.execute(
                sqlalchemy.insert(GroupMembership),
                [
                    {"id": generate_id(), "group_id": group_id, "subject_id": subject}
                    for subject in change.came
                ],
            )
        for ids in batched(change.left, MAX_IDS):
            await self.session.execute(
                sqlalchemy
                .delete(GroupMembership)
                .where(
                    GroupMembership.group_id == group_id,
                    GroupMembership.subject_id.in_(ids),
                )
                .execution_options(synchronize_session=False)
            )
        return change


class InvitationRepository(NeoZenRepository[Invitation]):
    """Invitations; implements `neozen.core.groups.InvitationRepository`."""

    model_type = Invitation

    async def get_by_id(self, invitation_id: str) -> Invitation | None:
        return await self.get_one_or_none(id=invitation_id, execution_options=_AS_NOW)

    async def get_by_hash(self, token_hash: str) -> Invitation | None:
        return await self.get_one_or_none(
            token_hash=token_hash, execution_options=_AS_NOW
        )

    async def list_pending_for_email(self, email: str) -> list[Invitation]:
        return await self._pending(email=email)

    async def list_pending(self) -> list[Invitation]:
        return await self._pending()

    async def list_pending_for_organization(
        self, organization_id: str
    ) -> list[Invitation]:
        return await self._pending(organization_id=organization_id)

    async def list_pending_for_subject(self, subject_id: str) -> list[Invitation]:
        email = await self.session.scalar(
            sqlalchemy.select(Subject.email).where(Subject.id == subject_id)
        )
        return [] if email is None else await self._pending(email=email)

    async def _pending(self, **filters: typing.Any) -> list[Invitation]:
        return await self.get_many_by(
            status=InvitationStatus.PENDING, execution_options=_AS_NOW, **filters
        )

    async def settle(self, obj: Invitation, status: str) -> bool:
        statement = (
            sqlalchemy
            .update(Invitation)
            .where(
                Invitation.id == obj.id,
                Invitation.status == InvitationStatus.PENDING,
                Invitation.token_hash == obj.token_hash,
            )
            .values(status=status)
            .execution_options(synchronize_session=False)
        )
        result = typing.cast(
            "CursorResult[typing.Any]", await self.session.execute(statement)
        )
        if result.rowcount != 1:
            return False
        set_committed_value(obj, "status", status)
        return True


class InvitationGrantRepository(NeoZenRepository[InvitationGrant]):
    """Implements `neozen.core.groups.grants.InvitationGrantRepository`."""

    model_type = InvitationGrant

    async def pending_in(self, scope: Scope) -> list[InvitationGrant]:
        its = (
            InvitationGrant.scope_type == scope.type.value,
            InvitationGrant.scope_id == scope.id,
            InvitationGrant.resource_type == scope.resource_type,
        )
        await begin_on_sqlite(self.session)
        # In one order, for two of these not to wait for each other.
        locked = await self.session.scalars(
            sqlalchemy
            .select(Invitation.id)
            .where(
                Invitation.status == InvitationStatus.PENDING,
                Invitation.id.in_(
                    sqlalchemy.select(InvitationGrant.invitation_id).where(*its)
                ),
            )
            .order_by(Invitation.id)
            .with_for_update()
        )
        # The grants apart: one that was accepted or renewed meanwhile has others.
        pending = set(locked)
        grants = await self.session.scalars(
            sqlalchemy.select(InvitationGrant).where(*its)
        )
        return [grant for grant in grants if grant.invitation_id in pending]


class GroupRoleAssignmentRepository(_HeldOnceRepository[GroupRoleAssignment]):
    """Repository for GroupRoleAssignment model."""

    model_type = GroupRoleAssignment
    holder = "group_id"


class OrganizationRepository(NeoZenRepository[Organization]):
    """Organizations; implements `neozen.core.organizations.OrganizationRepository`."""

    model_type = Organization

    async def lock(self, organization_id: str) -> bool:
        """An update, since SQLite has no SELECT FOR UPDATE. It changes nothing:
        without a value of its own, `updated_at` would move."""
        result = typing.cast(
            "CursorResult[typing.Any]",
            await self.session.execute(
                sqlalchemy
                .update(Organization)
                .where(Organization.id == organization_id)
                .values(updated_at=Organization.updated_at)
                .execution_options(synchronize_session=False)
            ),
        )
        return result.rowcount == 1

    async def with_member(self, subject_id: str) -> list[Organization]:
        statement = (
            sqlalchemy
            .select(Organization)
            .join(
                OrganizationMembership,
                OrganizationMembership.organization_id == Organization.id,
            )
            .where(OrganizationMembership.subject_id == subject_id)
            .order_by(Organization.name, Organization.id)
        )
        return list(await self.session.scalars(statement))


class OrganizationMembershipRepository(NeoZenRepository[OrganizationMembership]):
    """Implements `neozen.core.organizations.OrganizationMembershipRepository`."""

    model_type = OrganizationMembership

    async def active_members(self, organization_id: str) -> frozenset[str]:
        statement = (
            sqlalchemy
            .select(OrganizationMembership.subject_id)
            .join(Subject, Subject.id == OrganizationMembership.subject_id)
            .where(
                OrganizationMembership.organization_id == organization_id,
                Subject.is_active.is_(True),
            )
        )
        return frozenset(await self.session.scalars(statement))


__all__ = [
    "ApiTokenRepository",
    "BackupCodeRepository",
    "EmailChangeTokenRepository",
    "EmailVerificationTokenRepository",
    "GroupMembershipRepository",
    "GroupRepository",
    "GroupRoleAssignmentRepository",
    "InvitationRepository",
    "NeoZenRepository",
    "OAuthStateRepository",
    "OrganizationMembershipRepository",
    "OrganizationRepository",
    "PasswordHistoryRepository",
    "RoleAssignmentRepository",
    "RoleRepository",
    "SessionRepository",
    "SocialAccountRepository",
    "SubjectRepository",
    "WebAuthnChallengeRepository",
    "WebAuthnCredentialRepository",
    "savepoint",
]
