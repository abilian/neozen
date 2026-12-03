"""SQLAlchemy models for NeoZen.

This module contains all SQLAlchemy ORM models used by NeoZen:
- Subject: Authentication subjects (users)
- Session: Authentication sessions
- EmailVerificationToken: Email verification tokens
- EmailChangeToken: Email change links
- Role: Authorization roles
- RoleAssignment: Role assignments to subjects
- PasswordHistory: Password history for reuse prevention
- BackupCode: TOTP backup codes
- SocialAccount: OAuth social login accounts
- OAuthState: OAuth authorization state for PKCE
- WebAuthnCredential: WebAuthn/Passkey credentials
- WebAuthnChallenge: WebAuthn challenge storage
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from advanced_alchemy.base import AuditColumns
from sqlalchemy import (
    Boolean,
    DateTime,
    Dialect,
    Enum,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    false,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, synonym
from sqlalchemy.types import TypeDecorator

from neozen.core.authz.models import INCLUDES_ROOM, ScopeType
from neozen.storage.sqlalchemy.base import Base


class Email(TypeDecorator[str]):
    """An email address, lowercased on its way to the database.

    Values stored and values compared against both go through it, so
    every lookup by email ignores case, `Alice@example.com` finds
    `alice@example.com`, and two subjects can't differ only by case.
    """

    impl = String(255)
    cache_ok = True

    def process_bind_param(self, value: str | None, dialect: Any) -> str | None:
        return None if value is None else value.lower()


class Subject(AuditColumns, Base):
    """SQLAlchemy model for authentication subjects (users).

    Implements the fields required by:
    - EmailSubjectModel (email)
    - UsernameSubjectModel (username)
    - PasswordSubjectModel (hashed_password)
    """

    __tablename__ = "subjects"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    email: Mapped[str] = mapped_column(Email(), unique=True, nullable=False, index=True)
    username: Mapped[str | None] = mapped_column(
        String(32), unique=True, nullable=True, index=True
    )
    hashed_password: Mapped[str | None] = mapped_column(Text(), nullable=True)
    password_changed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean(), default=True, nullable=False)
    is_verified: Mapped[bool] = mapped_column(Boolean(), default=False, nullable=False)
    # TOTP fields
    totp_secret: Mapped[str | None] = mapped_column(Text(), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean(), default=False, nullable=False)
    totp_confirmed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # The time step of the last accepted code: a code is good only once.
    totp_last_counter: Mapped[int | None] = mapped_column(Integer(), nullable=True)

    @property
    def is_authenticated(self) -> bool:
        """Signed in, as Flask's `current_user` asks: a loaded subject is."""
        return True

    def __repr__(self) -> str:
        return f"<Subject id={self.id} email={self.email}>"


class Session(Base):
    """SQLAlchemy model for authentication sessions.

    Implements the fields required by SessionModel.
    """

    __tablename__ = "sessions"

    token_hash: Mapped[str] = mapped_column(String(128), primary_key=True)
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(Text(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    last_activity_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    # A digest of the password hash the sign-in checked (`password_stamp`):
    # the session ends when it changes. None: opened without one.
    password_stamp: Mapped[str | None] = mapped_column(String(64), nullable=True)

    def __repr__(self) -> str:
        return f"<Session token_hash={self.token_hash[:8]}... subject_id={self.subject_id}>"


class ApiToken(Base):
    """A person's API token: implements `ApiTokenModel`."""

    __tablename__ = "api_tokens"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    hint: Mapped[str] = mapped_column(String(64), nullable=False)
    # The application's own names, separated by spaces.
    scopes: Mapped[str] = mapped_column(Text(), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # The organization or resource it is bound to: the value of a ScopeType,
    # as text, and the id; all NULL for a token bound to nothing.
    scope_type: Mapped[str | None] = mapped_column(String(16), nullable=True)
    scope_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resource_type: Mapped[str | None] = mapped_column(String(64), nullable=True)

    def __repr__(self) -> str:
        return f"<ApiToken id={self.id} hint={self.hint} subject_id={self.subject_id}>"


class _EmailTokenColumns:
    """A single-use token sent to an email address, for a subject."""

    token_hash: Mapped[str] = mapped_column(String(128), primary_key=True)
    email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    def __repr__(self) -> str:
        return (
            f"<{type(self).__name__} email={self.email} subject_id={self.subject_id}>"
        )


class EmailVerificationToken(_EmailTokenColumns, Base):
    """SQLAlchemy model for email verification tokens.

    Implements the fields required by EmailVerificationTokenModel.
    """

    __tablename__ = "email_verification_tokens"


class EmailChangeToken(_EmailTokenColumns, Base):
    """Links of `EmailChangeService`, each holding the new address.

    Apart from verification tokens, so one can't pass for the other.
    """

    __tablename__ = "email_change_tokens"


class Role(AuditColumns, Base):
    """SQLAlchemy model for authorization roles.

    A role is a named collection of permissions that can be assigned
    to subjects.
    """

    __tablename__ = "roles"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    description: Mapped[str] = mapped_column(Text(), nullable=False, default="")
    # Comma-separated permission strings: all the role grants, those of the
    # roles it includes too, as `RoleService` keeps them.
    permissions: Mapped[str] = mapped_column(Text(), nullable=False, default="")
    is_system: Mapped[bool] = mapped_column(Boolean(), default=False, nullable=False)
    # The names of the roles it includes, comma-separated; `included`, all of
    # them, transitively; `own_permissions`, its own permissions once it
    # includes some (NULL: `permissions` are all its own).
    includes: Mapped[str] = mapped_column(
        String(INCLUDES_ROOM), nullable=False, default="", server_default=""
    )
    included: Mapped[str] = mapped_column(
        String(INCLUDES_ROOM), nullable=False, default="", server_default=""
    )
    own_permissions: Mapped[str | None] = mapped_column(Text(), nullable=True)

    def __repr__(self) -> str:
        return f"<Role id={self.id} name={self.name}>"

    def get_permissions_list(self) -> list[str]:
        """Return permissions as a list."""
        return permissions_list(self.permissions)

    def set_permissions_list(self, permissions: list[str]) -> None:
        """Set permissions from a list."""
        self.permissions = ",".join(permissions)


def _indexes_expressions(*_: Any, dialect: Dialect, **__: Any) -> bool:
    """Whether the database has indexes on expressions (MariaDB doesn't)."""
    return dialect.name in {"sqlite", "postgresql"}


def permissions_list(permissions: str | None) -> list[str]:
    """A role's permissions, stored comma-separated."""
    if not permissions:
        return []
    return [p.strip() for p in permissions.split(",") if p.strip()]


class RoleAssignment(Base):
    """SQLAlchemy model for role assignments.

    Links a subject to a role with optional scoping.
    """

    __tablename__ = "role_assignments"
    __table_args__ = (
        # A role is held once in a scope. NULLs, which an index takes for
        # different, are read as empty; MariaDB has no index on expressions.
        Index(
            "uq_role_assignments_held_once",
            "subject_id",
            "role_id",
            "scope_type",
            text("coalesce(scope_id, '')"),
            text("coalesce(resource_type, '')"),
            unique=True,
        ).ddl_if(callable_=_indexes_expressions),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("roles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scope_type: Mapped[ScopeType] = mapped_column(
        Enum(ScopeType),
        default=ScopeType.GLOBAL,
        nullable=False,
    )
    scope_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        index=True,
    )
    granted_by: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="SET NULL"),
        nullable=True,
    )
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    # What kind of resource scope_id is, for a resource scope.
    resource_type: Mapped[str | None] = mapped_column(String(64), nullable=True)

    def __repr__(self) -> str:
        return f"<RoleAssignment subject={self.subject_id} role={self.role_id}>"


class PasswordHistory(Base):
    """SQLAlchemy model for password history.

    Tracks previously used passwords to prevent reuse.
    """

    __tablename__ = "password_history"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    hashed_password: Mapped[str] = mapped_column(Text(), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<PasswordHistory id={self.id} subject_id={self.subject_id}>"


class BackupCode(Base):
    """SQLAlchemy model for TOTP backup codes.

    One-time use codes for account recovery when TOTP device is unavailable.
    """

    __tablename__ = "backup_codes"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    code_hash: Mapped[str] = mapped_column(Text(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )

    def __repr__(self) -> str:
        return f"<BackupCode id={self.id} subject_id={self.subject_id}>"


class SocialAccount(AuditColumns, Base):
    """SQLAlchemy model for OAuth social login accounts.

    Links a subject to an external OAuth provider account.
    """

    __tablename__ = "social_accounts"
    __table_args__ = (
        UniqueConstraint(
            "provider_id", "provider_user_id", name="uq_social_accounts_provider_user"
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    provider_id: Mapped[str] = mapped_column(
        String(32), nullable=False, index=True
    )  # e.g., "google", "github"
    provider_user_id: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True
    )
    email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    access_token: Mapped[str | None] = mapped_column(Text(), nullable=True)
    refresh_token: Mapped[str | None] = mapped_column(Text(), nullable=True)
    token_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    def __repr__(self) -> str:
        return (
            f"<SocialAccount provider={self.provider_id} subject_id={self.subject_id}>"
        )


class OAuthState(Base):
    """SQLAlchemy model for OAuth authorization state.

    Stores temporary state for OAuth flows with PKCE support.
    """

    __tablename__ = "oauth_states"

    state: Mapped[str] = mapped_column(String(64), primary_key=True)
    code_verifier: Mapped[str] = mapped_column(String(128), nullable=False)
    redirect_uri: Mapped[str] = mapped_column(Text(), nullable=False)
    provider_id: Mapped[str] = mapped_column(String(32), nullable=False)
    existing_subject_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=True,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    def __repr__(self) -> str:
        return f"<OAuthState state={self.state[:8]}... provider={self.provider_id}>"


class WebAuthnCredential(Base):
    """SQLAlchemy model for WebAuthn/Passkey credentials.

    Stores public keys for passwordless authentication.
    """

    __tablename__ = "webauthn_credentials"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    credential_id: Mapped[str] = mapped_column(
        String(255), unique=True, nullable=False, index=True
    )
    public_key: Mapped[str] = mapped_column(Text(), nullable=False)
    sign_count: Mapped[int] = mapped_column(nullable=False, default=0)
    transports: Mapped[str] = mapped_column(
        String(255), nullable=False, default=""
    )  # Comma-separated
    device_type: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    backed_up: Mapped[bool] = mapped_column(Boolean(), default=False, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    last_used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    def __repr__(self) -> str:
        return f"<WebAuthnCredential id={self.id} subject_id={self.subject_id}>"


class WebAuthnChallenge(Base):
    """SQLAlchemy model for WebAuthn challenges.

    Temporary storage for registration/authentication challenges.
    """

    __tablename__ = "webauthn_challenges"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    challenge: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    subject_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    operation: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # "registration" or "authentication"
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    def __repr__(self) -> str:
        return f"<WebAuthnChallenge id={self.id} operation={self.operation}>"


class Group(AuditColumns, Base):
    """SQLAlchemy model for user groups.

    Groups allow organizing users and assigning roles collectively.

    `managed_by` names the directory, or the application's rule, that
    keeps the group; null for administrators. `external_id` is the
    directory's own id for it.
    """

    __tablename__ = "groups"
    __table_args__ = (
        # A name once among a keeper's groups, in an organization or in none:
        # absent values, which NULL would make different, are read as empty.
        Index(
            "uq_groups_name",
            "name",
            text("coalesce(organization_id, '')"),
            text("coalesce(managed_by, '')"),
            unique=True,
        ).ddl_if(callable_=_indexes_expressions),
        Index(
            "uq_groups_managed_by_external_id",
            "managed_by",
            "external_id",
            unique=True,
        ),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text(), nullable=False, default="")
    organization_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    is_active: Mapped[bool] = mapped_column(Boolean(), default=True, nullable=False)
    created_by: Mapped[str | None] = mapped_column(
        String(64),
        # Named: the migration that adds it can drop it.
        ForeignKey(
            "subjects.id", ondelete="SET NULL", name="fk_groups_created_by_subjects"
        ),
        nullable=True,
    )
    managed_by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    external_id: Mapped[str | None] = mapped_column(String(255), nullable=True)

    def __repr__(self) -> str:
        return f"<Group id={self.id} name={self.name}>"


class GroupMembership(Base):
    """SQLAlchemy model for group membership.

    Links subjects to groups.
    """

    __tablename__ = "group_memberships"
    __table_args__ = (
        UniqueConstraint("group_id", "subject_id", name="uq_group_memberships_member"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    group_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("groups.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    added_by: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="SET NULL"),
        nullable=True,
    )

    # The core's name for it (`neozen.core.groups.GroupMembership`).
    joined_at: Mapped[datetime] = synonym("added_at")

    def __repr__(self) -> str:
        return f"<GroupMembership group={self.group_id} subject={self.subject_id}>"


class Invitation(Base):
    """Invitations to join, with the roles they come with.

    The token's hash, not the token; `InvitationService` decides what
    accepting one does.
    """

    __tablename__ = "invitations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(256), nullable=False, unique=True)
    email: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    invited_by: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="SET NULL"),
        nullable=True,
    )
    role_names_json: Mapped[str] = mapped_column(Text(), nullable=False, default="[]")
    message: Mapped[str] = mapped_column(Text(), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    accepted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    accepted_by: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="SET NULL"),
        nullable=True,
    )
    organization_id: Mapped[str | None] = mapped_column(
        String(64),
        # Named: the migration that adds it can drop it.
        ForeignKey(
            "organizations.id",
            ondelete="SET NULL",
            name="fk_invitations_organization_id_organizations",
        ),
        nullable=True,
        index=True,
    )
    as_member: Mapped[bool] = mapped_column(
        Boolean(), default=False, server_default=false(), nullable=False
    )
    # Not told by invited_by, which a deleted inviter leaves null too.
    by_application: Mapped[bool] = mapped_column(
        Boolean(), default=False, server_default=false(), nullable=False
    )

    def __repr__(self) -> str:
        return f"<Invitation id={self.id} email={self.email} status={self.status}>"


class InvitationGrant(Base):
    """A role that an invitation gives in an organization or on a resource."""

    __tablename__ = "invitation_grants"
    __table_args__ = (Index("ix_invitation_grants_scope", "scope_type", "scope_id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    invitation_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("invitations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("roles.id", ondelete="CASCADE"), nullable=False
    )
    # The value of a ScopeType, as text: an enum's values take a migration.
    scope_type: Mapped[str] = mapped_column(String(16), nullable=False)
    scope_id: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str | None] = mapped_column(String(64), nullable=True)

    def __repr__(self) -> str:
        return f"<InvitationGrant invitation={self.invitation_id} role={self.role_id}>"


class GroupRoleAssignment(Base):
    """SQLAlchemy model for assigning roles to groups.

    All members of the group inherit these roles, in the scope given and
    until it expires, as a subject's own (`RoleAssignment`).
    """

    __tablename__ = "group_role_assignments"
    __table_args__ = (
        Index(
            "uq_group_role_assignments_held_once",
            "group_id",
            "role_id",
            "scope_type",
            text("coalesce(scope_id, '')"),
            text("coalesce(resource_type, '')"),
            unique=True,
        ).ddl_if(callable_=_indexes_expressions),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    group_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("groups.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("roles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    granted_by: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="SET NULL"),
        nullable=True,
    )
    scope_type: Mapped[ScopeType] = mapped_column(
        Enum(ScopeType),
        default=ScopeType.GLOBAL,
        # The migration adds the column to rows already there.
        server_default=ScopeType.GLOBAL.name,
        nullable=False,
    )
    scope_id: Mapped[str | None] = mapped_column(
        String(64),
        nullable=True,
        index=True,
    )
    resource_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    def __repr__(self) -> str:
        return f"<GroupRoleAssignment group={self.group_id} role={self.role_id}>"


class Organization(AuditColumns, Base):
    """SQLAlchemy model for organizations (multi-tenancy).

    Organizations scope users, groups, and resources for multi-tenant deployments.
    """

    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    slug: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    domain: Mapped[str | None] = mapped_column(
        String(255), unique=True, nullable=True, index=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean(), default=True, nullable=False)
    # Settings stored as JSON
    settings_json: Mapped[str] = mapped_column(Text(), nullable=False, default="{}")

    def __repr__(self) -> str:
        return f"<Organization id={self.id} name={self.name}>"


class OrganizationMembership(Base):
    """SQLAlchemy model for who belongs to an organization.

    What they may do there is roles', in the organization's scope.
    """

    __tablename__ = "organization_memberships"

    organization_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        primary_key=True,
    )
    subject_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="CASCADE"),
        primary_key=True,
        index=True,
    )
    joined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    added_by: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("subjects.id", ondelete="SET NULL"),
        nullable=True,
    )

    def __repr__(self) -> str:
        return (
            f"<OrganizationMembership organization={self.organization_id} "
            f"subject={self.subject_id}>"
        )


__all__ = [
    "ApiToken",
    "BackupCode",
    "EmailChangeToken",
    "EmailVerificationToken",
    "Group",
    "GroupMembership",
    "GroupRoleAssignment",
    "Invitation",
    "OAuthState",
    "Organization",
    "OrganizationMembership",
    "PasswordHistory",
    "Role",
    "RoleAssignment",
    "Session",
    "SocialAccount",
    "Subject",
    "WebAuthnChallenge",
    "WebAuthnCredential",
]
