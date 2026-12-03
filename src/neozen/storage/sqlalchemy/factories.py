"""SQLAlchemy session-scoped service factories for NeoZen.

These factories handle the lifecycle of SQLAlchemy async sessions when using
NeoZen's core services. They create services lazily with proper session scope,
solving the integration challenge between stateless core services and
session-per-request database patterns.

Example usage:
    from sqlalchemy.ext.asyncio import async_sessionmaker
    from neozen.storage.sqlalchemy import (
        RoleServiceFactory,
        SessionServiceFactory,
        create_engine,
    )

    engine = create_engine("sqlite+aiosqlite:///app.db")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    session_service = SessionServiceFactory(session_factory, secret_key="...")
    role_service = RoleServiceFactory(session_factory)

    # Create a session for a user
    token = await session_service.create_session(subject_id)

    # Assign a role
    await role_service.assign_role(subject_id, "admin")
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable, Collection
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast

from sqlalchemy import exists, select, update
from sqlalchemy.ext.asyncio import async_scoped_session

from neozen.core.api_tokens.service import ApiTokenService, check_api_token_prefix
from neozen.core.authz.exceptions import RoleAssignmentNotFound
from neozen.core.authz.models import Role, Scope, ScopeType
from neozen.core.authz.services import (
    AuthorizationService,
    RoleAssignmentModelProtocol,
    RoleService,
)
from neozen.core.groups.grants import InvitationGrants
from neozen.core.groups.invitations import InvitationConfig, InvitationService
from neozen.core.organizations.models import APPLICATION, Actor
from neozen.core.organizations.service import OrganizationService
from neozen.core.session.service import (
    DEFAULT_SESSION_LIFETIME,
    DEFAULT_SESSION_TOKEN_PREFIX,
    SessionError,
    SessionService,
)
from neozen.storage.base import DoesNotExist
from neozen.storage.sqlalchemy.models import (
    ApiToken,
    Session,
    Subject,
)
from neozen.storage.sqlalchemy.oauth_models import OAuthAccessToken, OAuthRefreshToken
from neozen.storage.sqlalchemy.repositories import (
    ApiTokenRepository,
    GroupMembershipRepository,
    GroupRepository,
    GroupRoleAssignmentRepository,
    InvitationGrantRepository,
    InvitationRepository,
    OrganizationMembershipRepository,
    OrganizationRepository,
    RoleAssignmentRepository,
    RoleRepository,
    SessionRepository,
    SubjectRepository,
)
from neozen.storage.sqlalchemy.security_repositories import SQLAlchemyAuditRecorder

if TYPE_CHECKING:
    from sqlalchemy.engine import CursorResult
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

    from neozen.core.authz.policy import Policy
    from neozen.core.organizations.models import ResourcesIn
    from neozen.storage.sqlalchemy.superadmins import AnySession


def request_sessions(session_factory: async_sessionmaker) -> async_scoped_session:
    """A session proxy for long-lived repositories: one real session per task.

    Build the OAuth repositories on it once at startup. Each request, which
    runs in its own task, then gets its own session; `request_transaction`
    ends it.
    """
    return async_scoped_session(session_factory, scopefunc=_current_task)


def _current_task() -> asyncio.Task[Any] | None:
    """The running task; None before any loop runs, when an app built at
    import time constructs its repositories (they read the dialect).

    Every caller outside a loop shares that one session: fine for building
    repositories, wrong for queries from threads without a loop.
    """
    try:
        return asyncio.current_task()
    except RuntimeError:
        return None


def request_transaction(
    sessions: async_scoped_session,
) -> Callable[[], AbstractAsyncContextManager[None]]:
    """The `transaction` for the OAuth routes, on `request_sessions`.

    Commits when the work returns, so the reply never reports what a failed
    commit lost. Rolls back on an exception. Either way the task's session
    is closed.
    """

    @asynccontextmanager
    async def transaction() -> AsyncGenerator[None]:
        try:
            yield
            await sessions.commit()
        finally:
            await sessions.remove()

    return transaction


def session_service(
    session: AsyncSession,
    secret_key: str,
    *,
    lifetime: timedelta = DEFAULT_SESSION_LIFETIME,
    inactivity_timeout: timedelta | None = None,
    max_sessions_per_subject: int | None = None,
) -> SessionService[Any]:
    """A `SessionService` on the SQLAlchemy repository, in one session.

    For an application that runs NeoZen's sessions in its own database
    session (one per request), so they commit with the rest of its work.
    `SessionServiceFactory` opens a session per call instead. Nothing is
    committed: the caller commits. `max_sessions_per_subject=1` ends a
    subject's other sessions when it signs in.
    """
    repo = SessionRepository(session=session)
    return SessionService(
        storage=repo,
        hash_key=secret_key,
        lifetime=lifetime,
        inactivity_timeout=inactivity_timeout,
        max_sessions_per_subject=max_sessions_per_subject,
    )


class SessionServiceFactory:
    """Factory for creating SessionService instances per request.

    The SessionService requires a repository, but repositories need database
    sessions. This factory creates services lazily with proper session scope.
    """

    # Its sessions have the default prefix.
    token_prefix = DEFAULT_SESSION_TOKEN_PREFIX

    def __init__(
        self,
        session_factory: async_sessionmaker,
        secret_key: str,
        *,
        lifetime: timedelta = DEFAULT_SESSION_LIFETIME,
        inactivity_timeout: timedelta | None = None,
        max_sessions_per_subject: int | None = None,
    ) -> None:
        """Initialize the factory.

        Args:
            session_factory: SQLAlchemy async session factory.
            secret_key: Secret key for session token hashing.
            lifetime: The longest a session lasts after sign-in.
            inactivity_timeout: A session unused this long expires; each
                use extends it, up to `lifetime`. None: no timeout, the
                session lasts its whole lifetime.
            max_sessions_per_subject: Signing in beyond it ends the oldest
                sessions; 1 ends the previous one. None: no limit.
        """
        self.session_factory = session_factory
        self.secret_key = secret_key
        self.lifetime = lifetime
        self.inactivity_timeout = inactivity_timeout
        self.max_sessions_per_subject = max_sessions_per_subject

    def _service(self, db_session: AsyncSession) -> SessionService[Any]:
        return session_service(
            db_session,
            self.secret_key,
            lifetime=self.lifetime,
            inactivity_timeout=self.inactivity_timeout,
            max_sessions_per_subject=self.max_sessions_per_subject,
        )

    async def create_session(
        self,
        subject_id: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        password_stamp: str | None = None,
    ) -> str:
        """Create a new session for a subject.

        Args:
            subject_id: The subject ID.
            ip_address: Client IP address.
            user_agent: Client user agent.
            password_stamp: The stamp of the password the sign-in checked.

        Returns:
            The plaintext session token.
        """
        async with self.session_factory() as db_session:
            service = self._service(db_session)
            token = await service.create_session(
                subject_id,
                ip_address=ip_address,
                user_agent=user_agent,
                password_stamp=password_stamp,
            )
            await db_session.commit()
            return token

    async def stamp_session(self, token_hash: str, password_stamp: str) -> None:
        """Let a session stand for a new password (`SessionService`)."""
        async with self.session_factory() as db_session:
            await self._service(db_session).stamp_session(token_hash, password_stamp)
            await db_session.commit()

    async def validate_session(
        self,
        token: str,
        *,
        update_activity: bool = True,
    ) -> Session | None:
        """Validate a session token.

        Args:
            token: The plaintext session token.
            update_activity: Whether to update last activity timestamp.

        Returns:
            The session record if valid, None otherwise.
        """
        async with self.session_factory() as db_session:
            service = self._service(db_session)
            try:
                session = await service.validate_session(
                    token, update_activity=update_activity
                )
                if update_activity:
                    await db_session.commit()
                return session
            except SessionError:
                return None

    async def revoke_session_by_token(self, token: str) -> None:
        """Revoke a session by its token.

        Args:
            token: The plaintext session token.
        """
        async with self.session_factory() as db_session:
            service = self._service(db_session)
            await service.revoke_session_by_token(token)
            await db_session.commit()

    async def revoke_all_sessions(
        self, subject_id: str, *, except_token_hash: str | None = None
    ) -> int:
        """Revoke every session of a subject, but the one excepted.

        Args:
            subject_id: The subject ID.
            except_token_hash: The token hash of a session to keep.

        Returns:
            The number of sessions revoked.
        """
        async with self.session_factory() as db_session:
            service = self._service(db_session)
            count = await service.revoke_all_sessions(
                subject_id, except_token_hash=except_token_hash
            )
            await db_session.commit()
            return count


def api_token_service(session: AnySession) -> ApiTokenService[Any]:
    """An `ApiTokenService` on the SQLAlchemy repository, in one session.

    Issuing and revoking write to `audit_logs` in the same session. Nothing
    is committed: the caller commits.
    """
    return ApiTokenService(
        ApiTokenRepository(session=session),
        audit=SQLAlchemyAuditRecorder(session),
    )


class ApiTokenServiceFactory:
    """An `ApiTokenValidator` that opens a database session per call.

    For a framework extension's middleware, which validates a token before
    the request has a session of its own. The `last_used_at` it writes is
    committed at once.
    """

    def __init__(self, session_factory: async_sessionmaker, *, prefix: str) -> None:
        """Tokens beginning with `prefix`, in `session_factory`'s database.

        Raises:
            ValueError: An empty prefix.
        """
        check_api_token_prefix(prefix)
        self.session_factory = session_factory
        self.prefix = prefix

    async def validate(self, secret: str) -> ApiToken:
        """The token whose secret this is; see `ApiTokenService.validate`."""
        async with self.session_factory() as db_session:
            token = await api_token_service(db_session).validate(secret)
            await db_session.commit()
            return token

    async def revoke_all(self, subject_id: Any, *, actor_id: Actor) -> int:
        """Revoke every token of a subject's, and commit; for a reset."""
        async with self.session_factory() as db_session:
            count = await api_token_service(db_session).revoke_all(
                subject_id, actor_id=actor_id
            )
            await db_session.commit()
            return count


async def end_api_tokens(session: AnySession, subject_id: Any) -> int:
    """Revoke every token of a subject's that is deactivated.

    The audit rows name no actor: the application ends them. Nothing is
    committed: the caller commits.
    """
    return await api_token_service(session).revoke_all(subject_id, actor_id=APPLICATION)


async def end_oauth_tokens(session: AnySession, subject_id: Any) -> int:
    """Revoke a subject's OAuth access and refresh tokens, for every client.

    How many were live. Nothing is committed: the caller commits. A JWT
    access token is checked by resource servers without its row: it lasts
    until it expires, an hour by default.
    """
    now = datetime.now(UTC)
    revoked = 0
    # Refresh tokens first, until none is left (as `_revoke_all`): an UPDATE
    # skips the rows inserted after it began, those of a refresh committing
    # meanwhile, which a new statement sees.
    for model in (OAuthRefreshToken, OAuthAccessToken):
        live = (model.subject_id == str(subject_id), model.revoked_at.is_(None))
        while True:
            result = await session.execute(
                update(model).where(*live).values(revoked_at=now)
            )
            revoked += cast("CursorResult[Any]", result).rowcount
            if not await session.scalar(select(exists().where(*live))):
                break
    return revoked


class OAuthTokenRevokerFactory:
    """An `OAuthTokenRevoker` that opens a database session per call.

    For `PasswordResetService` and `AccountRecoveryService`: whoever held the
    account may hold an OAuth client's refresh token too.
    """

    def __init__(self, session_factory: async_sessionmaker) -> None:
        self.session_factory = session_factory

    async def revoke_all_oauth_tokens(self, subject_id: Any) -> int:
        """Revoke the subject's OAuth tokens (`end_oauth_tokens`), and commit."""
        async with self.session_factory() as db_session:
            revoked = await end_oauth_tokens(db_session, subject_id)
            await db_session.commit()
            return revoked


def role_service(session: AnySession) -> RoleService[Any, Any]:
    """A `RoleService` on the SQLAlchemy repositories, in one session."""
    return RoleService(
        role_repository=RoleRepository(session=session),
        role_assignment_repository=RoleAssignmentRepository(session=session),
        group_role_repository=GroupRoleAssignmentRepository(session=session),
    )


def organization_service(
    session: AnySession,
    *,
    resources_in: ResourcesIn,
    policies: list[Policy] | None = None,
) -> OrganizationService[Any, Any]:
    """An `OrganizationService` on the SQLAlchemy repositories, in one session.

    Args:
        session: The session; the caller commits.
        resources_in: Which of the resources someone holds a role on are an
            organization's (`no_resources` if you give no role on resources).
        policies: Those of your own `AuthorizationService`.
    """
    roles = role_service(session)
    return OrganizationService(
        OrganizationRepository(session=session),
        OrganizationMembershipRepository(session=session),
        AuthorizationService(roles, policies=policies),
        resources_in=resources_in,
        invitation_grants=InvitationGrants(
            InvitationGrantRepository(session=session),
            InvitationRepository(session=session),
            roles,
        ),
        groups=GroupRepository(session=session),
        group_memberships=GroupMembershipRepository(session=session),
    )


def invitation_service(
    session: AnySession,
    config: InvitationConfig,
    token_hash_key: str,
    organizations: OrganizationService[Any, Any],
) -> InvitationService[Any]:
    """An `InvitationService` on the SQLAlchemy repositories, in one session.

    Args:
        session: The session, the same as `organizations`'; the caller commits.
        config: Lifetime, prefix and URL of the tokens.
        token_hash_key: The key the tokens are hashed with.
        organizations: From `organization_service`.
    """
    return InvitationService(
        config,
        InvitationRepository(session=session),
        token_hash_key,
        organizations=organizations,
        subjects=SubjectRepository(session=session),
    )


class RoleServiceFactory:
    """`RoleService` operations, each in its own database session.

    Roles are global: scoped and expired assignments don't count.
    """

    def __init__(self, session_factory: async_sessionmaker) -> None:
        """Initialize the factory.

        Args:
            session_factory: SQLAlchemy async session factory.
        """
        self.session_factory = session_factory

    async def assign_role(
        self,
        subject_id: str,
        role_name: str,
        *,
        granted_by: str | None = None,
        expires_at: datetime | None = None,
    ) -> RoleAssignmentModelProtocol:
        """Assign a role to a subject, globally.

        Args:
            subject_id: The subject ID.
            role_name: The role name to assign.
            granted_by: The subject ID who granted the role.
            expires_at: When the assignment ends; None, never.

        Returns:
            The role assignment record.
        """
        async with self.session_factory() as db_session:
            assignment = await role_service(db_session).assign_role(
                subject_id, role_name, granted_by=granted_by, expires_at=expires_at
            )
            await db_session.commit()
            return assignment

    async def revoke_role(self, subject_id: str, role_name: str) -> None:
        """Revoke a role from a subject; a role it doesn't hold is a no-op.

        Args:
            subject_id: The subject ID.
            role_name: The role name to revoke.
        """
        async with self.session_factory() as db_session:
            try:
                await role_service(db_session).revoke_role(subject_id, role_name)
            except RoleAssignmentNotFound:
                return
            await db_session.commit()

    async def get_roles(self, subject_id: str) -> list[Role]:
        """The subject's global, unexpired roles, with their permissions.

        Args:
            subject_id: The subject ID.
        """
        async with self.session_factory() as db_session:
            return await role_service(db_session).get_subject_roles(
                subject_id, scope_type=ScopeType.GLOBAL
            )

    async def get_roles_in(
        self, subject_id: str, scopes: Collection[Scope]
    ) -> list[Role]:
        """The subject's global, unexpired roles and those in the scopes:
        what a token bound to one of them may use."""
        async with self.session_factory() as db_session:
            return await role_service(db_session).roles_applying(subject_id, scopes)

    async def get_subject_roles(self, subject_id: str) -> list[str]:
        """Names of the subject's global, unexpired roles.

        Args:
            subject_id: The subject ID.

        Returns:
            List of role names.
        """
        return [role.name for role in await self.get_roles(subject_id)]

    async def has_role(self, subject_id: str, role_name: str) -> bool:
        """Check if a subject has a specific role.

        Args:
            subject_id: The subject ID.
            role_name: The role name to check.

        Returns:
            True if subject has the role.
        """
        return role_name in await self.get_subject_roles(subject_id)


def create_subject_loader(
    session_factory: async_sessionmaker,
) -> Callable[[str], Awaitable[Subject | None]]:
    """Create a subject loader function.

    Args:
        session_factory: SQLAlchemy async session factory.

    Returns:
        Async function that loads a subject by ID: None if it is unknown or
        deactivated.
    """

    async def load_subject(subject_id: str) -> Subject | None:
        async with session_factory() as db_session:
            repo = SubjectRepository(session=db_session)
            try:
                subject = await repo.get_one_by(id=subject_id)
            except DoesNotExist:
                return None
            # A deactivated subject's cookie signs nobody in.
            return subject if subject.is_active else None

    return load_subject


class ActiveSubjects:
    """`subject_status` for `OAuthTokenService`, on NeoZen's subject table."""

    def __init__(self, session_factory: async_sessionmaker) -> None:
        self._load = create_subject_loader(session_factory)

    async def is_active(self, subject_id: str, *, client_id: str) -> bool:
        """False for a deactivated or deleted subject, whatever the client."""
        return await self._load(subject_id) is not None


async def get_subject_roles(
    session_factory: async_sessionmaker, subject_id: str
) -> list[str]:
    """Get role names for a subject.

    Convenience function that creates a RoleServiceFactory and fetches roles.

    Args:
        session_factory: SQLAlchemy async session factory.
        subject_id: The subject ID.

    Returns:
        List of role names.
    """
    factory = RoleServiceFactory(session_factory)
    return await factory.get_subject_roles(subject_id)


__all__ = [
    "ApiTokenServiceFactory",
    "OAuthTokenRevokerFactory",
    "RoleServiceFactory",
    "SessionServiceFactory",
    "api_token_service",
    "create_subject_loader",
    "end_api_tokens",
    "end_oauth_tokens",
    "get_subject_roles",
    "role_service",
]
