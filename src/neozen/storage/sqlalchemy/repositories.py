"""Advanced-Alchemy repositories for NeoZen models."""

from __future__ import annotations

import typing

import sqlalchemy
from advanced_alchemy.base import ModelProtocol
from advanced_alchemy.exceptions import NotFoundError
from advanced_alchemy.filters import LimitOffset, OrderBy
from advanced_alchemy.repository import SQLAlchemyAsyncRepository
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import class_mapper
from sqlalchemy.orm.attributes import set_committed_value

from neozen.core.groups.invitations import InvitationStatus
from neozen.storage.base import DoesNotExist
from neozen.storage.sqlalchemy.models import (
    BackupCode,
    EmailChangeToken,
    EmailVerificationToken,
    Group,
    GroupMembership,
    GroupRoleAssignment,
    Invitation,
    OAuthState,
    Organization,
    PasswordHistory,
    Role,
    RoleAssignment,
    Session,
    SocialAccount,
    Subject,
    WebAuthnChallenge,
    WebAuthnCredential,
)

if typing.TYPE_CHECKING:
    from sqlalchemy.engine import CursorResult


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

    async def count(self, **filters: typing.Any) -> int:  # type: ignore[override]  # ty: ignore[incompatible-method-override]
        """Count models matching the given filters."""
        # Advanced-Alchemy's count method accepts filters
        return await super().count(**filters)

    async def exists(self, **filters: typing.Any) -> bool:  # type: ignore[override]  # ty: ignore[incompatible-method-override]
        """Check if any model exists matching the given filters."""
        # Advanced-Alchemy's exists method accepts filters
        return await super().exists(**filters)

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
    """Repository for Subject model."""

    model_type = Subject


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


def get_subject_repository(session: AsyncSession) -> SubjectRepository:
    """Factory function for SubjectRepository."""
    return SubjectRepository(session=session)


def get_session_repository(session: AsyncSession) -> SessionRepository:
    """Factory function for SessionRepository."""
    return SessionRepository(session=session)


def get_email_verification_token_repository(
    session: AsyncSession,
) -> EmailVerificationTokenRepository:
    """Factory function for EmailVerificationTokenRepository."""
    return EmailVerificationTokenRepository(session=session)


class RoleRepository(NeoZenRepository[Role]):
    """Repository for Role model."""

    model_type = Role


class RoleAssignmentRepository(NeoZenRepository[RoleAssignment]):
    """Repository for RoleAssignment model."""

    model_type = RoleAssignment


def get_role_repository(session: AsyncSession) -> RoleRepository:
    """Factory function for RoleRepository."""
    return RoleRepository(session=session)


def get_role_assignment_repository(session: AsyncSession) -> RoleAssignmentRepository:
    """Factory function for RoleAssignmentRepository."""
    return RoleAssignmentRepository(session=session)


class PasswordHistoryRepository(NeoZenRepository[PasswordHistory]):
    """Repository for PasswordHistory model."""

    model_type = PasswordHistory


def get_password_history_repository(session: AsyncSession) -> PasswordHistoryRepository:
    """Factory function for PasswordHistoryRepository."""
    return PasswordHistoryRepository(session=session)


class BackupCodeRepository(NeoZenRepository[BackupCode]):
    """Repository for BackupCode model."""

    model_type = BackupCode


def get_backup_code_repository(session: AsyncSession) -> BackupCodeRepository:
    """Factory function for BackupCodeRepository."""
    return BackupCodeRepository(session=session)


class SocialAccountRepository(NeoZenRepository[SocialAccount]):
    """Repository for SocialAccount model."""

    model_type = SocialAccount


def get_social_account_repository(session: AsyncSession) -> SocialAccountRepository:
    """Factory function for SocialAccountRepository."""
    return SocialAccountRepository(session=session)


class OAuthStateRepository(NeoZenRepository[OAuthState]):
    """Repository for OAuthState model."""

    model_type = OAuthState
    id_attribute = "state"


def get_oauth_state_repository(session: AsyncSession) -> OAuthStateRepository:
    """Factory function for OAuthStateRepository."""
    return OAuthStateRepository(session=session)


class WebAuthnCredentialRepository(NeoZenRepository[WebAuthnCredential]):
    """Repository for WebAuthnCredential model."""

    model_type = WebAuthnCredential


def get_webauthn_credential_repository(
    session: AsyncSession,
) -> WebAuthnCredentialRepository:
    """Factory function for WebAuthnCredentialRepository."""
    return WebAuthnCredentialRepository(session=session)


class WebAuthnChallengeRepository(NeoZenRepository[WebAuthnChallenge]):
    """Repository for WebAuthnChallenge model."""

    model_type = WebAuthnChallenge


def get_webauthn_challenge_repository(
    session: AsyncSession,
) -> WebAuthnChallengeRepository:
    """Factory function for WebAuthnChallengeRepository."""
    return WebAuthnChallengeRepository(session=session)


class GroupRepository(NeoZenRepository[Group]):
    """Groups; implements `neozen.core.groups.GroupRepository`."""

    model_type = Group

    async def get_by_id(self, group_id: str) -> Group | None:
        return await self.get_one_or_none(id=group_id)

    async def get_by_name(self, name: str) -> Group | None:
        """The first group of that name (the console allows several)."""
        found = await self.get_many_by(name=name, limit=1)
        return found[0] if found else None

    async def list_all(self) -> list[Group]:
        return await self.get_many_by()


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


class InvitationRepository(NeoZenRepository[Invitation]):
    """Invitations; implements `neozen.core.groups.InvitationRepository`."""

    model_type = Invitation

    async def get_by_id(self, invitation_id: str) -> Invitation | None:
        return await self.get_one_or_none(id=invitation_id)

    async def get_by_hash(self, token_hash: str) -> Invitation | None:
        return await self.get_one_or_none(token_hash=token_hash)

    async def list_pending_for_email(self, email: str) -> list[Invitation]:
        return await self.get_many_by(email=email, status=InvitationStatus.PENDING)

    async def list_pending(self) -> list[Invitation]:
        return await self.get_many_by(status=InvitationStatus.PENDING)

    async def settle(self, obj: Invitation, status: str) -> bool:
        statement = (
            sqlalchemy
            .update(Invitation)
            .where(
                Invitation.id == obj.id, Invitation.status == InvitationStatus.PENDING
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


class GroupRoleAssignmentRepository(NeoZenRepository[GroupRoleAssignment]):
    """Repository for GroupRoleAssignment model."""

    model_type = GroupRoleAssignment


class OrganizationRepository(NeoZenRepository[Organization]):
    """Repository for Organization model."""

    model_type = Organization


def get_group_repository(session: AsyncSession) -> GroupRepository:
    """Factory function for GroupRepository."""
    return GroupRepository(session=session)


def get_group_membership_repository(
    session: AsyncSession,
) -> GroupMembershipRepository:
    """Factory function for GroupMembershipRepository."""
    return GroupMembershipRepository(session=session)


def get_group_role_assignment_repository(
    session: AsyncSession,
) -> GroupRoleAssignmentRepository:
    """Factory function for GroupRoleAssignmentRepository."""
    return GroupRoleAssignmentRepository(session=session)


def get_organization_repository(session: AsyncSession) -> OrganizationRepository:
    """Factory function for OrganizationRepository."""
    return OrganizationRepository(session=session)


__all__ = [
    "BackupCodeRepository",
    "EmailChangeTokenRepository",
    "EmailVerificationTokenRepository",
    "GroupMembershipRepository",
    "GroupRepository",
    "GroupRoleAssignmentRepository",
    "InvitationRepository",
    "NeoZenRepository",
    "OAuthStateRepository",
    "OrganizationRepository",
    "PasswordHistoryRepository",
    "RoleAssignmentRepository",
    "RoleRepository",
    "SessionRepository",
    "SocialAccountRepository",
    "SubjectRepository",
    "WebAuthnChallengeRepository",
    "WebAuthnCredentialRepository",
    "get_backup_code_repository",
    "get_email_verification_token_repository",
    "get_group_membership_repository",
    "get_group_repository",
    "get_group_role_assignment_repository",
    "get_oauth_state_repository",
    "get_organization_repository",
    "get_password_history_repository",
    "get_role_assignment_repository",
    "get_role_repository",
    "get_session_repository",
    "get_social_account_repository",
    "get_subject_repository",
    "get_webauthn_challenge_repository",
    "get_webauthn_credential_repository",
]
