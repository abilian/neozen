"""Shared authentication backend base class.

Provides common session management functionality used by framework-specific backends.
"""

from __future__ import annotations

import contextlib
import typing
from collections.abc import Awaitable, Callable, Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from neozen.core.authz.models import ANONYMOUS
from neozen.core.session import (
    SessionError,
    SessionModel,
    keep_session,
    stamp_holds,
)
from neozen.core.utils import ensure_utc
from neozen.web.auth.permissions import missing_permission

if typing.TYPE_CHECKING:
    from neozen.core.authz.decision import TokenGrant
    from neozen.core.authz.models import Role, Scope
    from neozen.core.authz.policy import Policy
    from neozen.core.subject import SubjectLike

SameSitePolicy = typing.Literal["lax", "strict", "none"]
SubjectLoader = Callable[[str], Awaitable["SubjectLike | None"]]


class SubjectRolesProtocol(typing.Protocol):
    """Where role and permission checks find a subject's roles.

    `neozen.storage.sqlalchemy.RoleServiceFactory` implements it.
    """

    async def get_roles(self, subject_id: str) -> list[Role]:
        """The roles the subject holds, with their permissions."""
        ...


@typing.runtime_checkable
class PlacedRolesProtocol(typing.Protocol):
    """A role service that also finds the roles held in a scope, for a
    token bound to it. `RoleServiceFactory` implements it; without it, a
    bound token uses its holder's global roles alone."""

    async def get_roles_in(
        self, subject_id: str, scopes: Collection[Scope]
    ) -> list[Role]:
        """The subject's global roles and those in any of the scopes."""
        ...


class SessionServiceProtocol(typing.Protocol):
    """What the framework extensions ask of the sessions.

    `neozen.core.session.SessionService` implements it, and so does
    `neozen.storage.sqlalchemy.SessionServiceFactory`, which makes one per
    request. An invalid token raises `SessionError`, or gives None.
    """

    @property
    def lifetime(self) -> timedelta: ...

    @property
    def token_prefix(self) -> str:
        """What session tokens begin with: an API token's prefix differs."""
        ...

    async def create_session(
        self,
        subject_id: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        password_stamp: str | None = None,
    ) -> str: ...

    async def stamp_session(self, token_hash: str, password_stamp: str) -> None:
        """Let a session stand for the password its owner just changed."""
        ...

    async def validate_session(
        self, token: str, *, update_activity: bool = True
    ) -> SessionModel | None: ...

    async def revoke_session_by_token(self, token: str) -> None: ...

    async def revoke_all_sessions(
        self, subject_id: str, *, except_token_hash: str | None = None
    ) -> int: ...


@dataclass
class AuthBackendBase:
    """Base class for authentication backends.

    Provides common session management and cookie handling functionality.
    Framework-specific backends inherit from this class.

    Attributes:
        session_service: Service for session management.
        subject_loader: Async function to load subjects by ID.
        cookie_name: Name of the session cookie.
        cookie_max_age: How long a remembered sign-in's cookie lasts.
            None: the session's lifetime, so the browser keeps the cookie
            as long as the server keeps the session.
        cookie_secure: Whether cookie requires HTTPS.
        cookie_httponly: Whether cookie is HTTP-only.
        cookie_samesite: SameSite cookie policy.
        cookie_path: Cookie path.
        cookie_domain: Cookie domain (None for current domain).
        role_service: Where role and permission checks find a subject's
            roles. Without it they read the subject's own `has_role`,
            `has_permission`, `roles` and `permissions`.
        policies: What `permissions_required` asks besides the roles, as
            `AuthorizationService` does: a DENY wins over any role.
    """

    session_service: SessionServiceProtocol
    subject_loader: SubjectLoader

    # Cookie configuration
    cookie_name: str = "neozen_session"
    cookie_max_age: timedelta | None = None
    cookie_secure: bool = True
    cookie_httponly: bool = True
    cookie_samesite: SameSitePolicy = "lax"
    cookie_path: str = "/"
    cookie_domain: str | None = None

    role_service: SubjectRolesProtocol | None = None
    policies: Sequence[Policy] = ()

    async def subject_roles(self, session: SessionModel | None) -> list[Role] | None:
        """The roles of the session's subject, for `holds_any_role` and co.

        None without a role service. The subject is the session's, not the
        app's user object: an app with its own user table has its own ids.
        """
        if self.role_service is None:
            return None
        if session is None:
            return []
        return await self.role_service.get_roles(session.subject_id)

    async def missing_permission(
        self,
        session: SessionModel | None,
        user: typing.Any,
        permissions: Iterable[str],
    ) -> str | None:
        """The first of `permissions` the session's subject lacks, or None,
        from its global roles and the `policies` (`missing_permission`)."""
        return missing_permission(
            await self.subject_roles(session),
            user,
            permissions,
            subject_id=ANONYMOUS if session is None else session.subject_id,
            policies=self.policies,
        )

    async def token_missing_permission(
        self,
        subject_id: str,
        user: typing.Any,
        grant: TokenGrant,
        permissions: Iterable[str],
    ) -> str | None:
        """The first of `permissions` an API token can't be used for, or
        None: its holder must hold it, globally or where the token is
        bound, and one of its scopes must grant it (`decide`).

        `subject_id` is the token's, as a session's is: the user object an
        app loads may have ids of its own.
        """
        held: list[Role] | None = None
        if self.role_service is not None:
            if grant.bound is not None and isinstance(
                self.role_service, PlacedRolesProtocol
            ):
                held = await self.role_service.get_roles_in(subject_id, [grant.bound])
            else:
                held = await self.role_service.get_roles(subject_id)
        return missing_permission(
            held,
            user,
            permissions,
            subject_id=subject_id,
            policies=self.policies,
            token=grant,
        )

    async def get_session(self, token: str) -> SessionModel | None:
        """Validate a session token and return the session.

        Args:
            token: The session token from the cookie.

        Returns:
            The session if valid, None otherwise.
        """
        try:
            return await self.session_service.validate_session(token)
        except SessionError:
            return None

    async def get_subject(self, subject_id: str) -> SubjectLike | None:
        """Load a subject by ID.

        Args:
            subject_id: The subject's ID.

        Returns:
            The subject if found, None otherwise.
        """
        return await self.subject_loader(subject_id)

    async def session_subject(self, session: SessionModel) -> SubjectLike | None:
        """The session's subject; None if unknown, or if its password changed
        since the sign-in that opened the session (`stamp_holds`)."""
        subject = await self.subject_loader(session.subject_id)
        if subject is None or not stamp_holds(session, subject):
            return None
        return subject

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
            subject_id: The subject's ID.
            ip_address: Client IP address.
            user_agent: Client user agent.
            password_stamp: The stamp of the password the sign-in checked.

        Returns:
            The session token.
        """
        return await self.session_service.create_session(
            subject_id=subject_id,
            ip_address=ip_address,
            user_agent=user_agent,
            password_stamp=password_stamp,
        )

    async def keep_session(self, session: SessionModel, subject: SubjectLike) -> int:
        """After a password change: see `neozen.core.session.keep_session`."""
        return await keep_session(self.session_service, session, subject)

    async def revoke_session(self, token: str) -> None:
        """Revoke a session by its token.

        Args:
            token: The session token to revoke.
        """
        with contextlib.suppress(SessionError):
            await self.session_service.revoke_session_by_token(token)

    def _get_cookie_kwargs(self, *, remember: bool = True) -> dict[str, typing.Any]:
        """Get common cookie kwargs for set_cookie calls.

        Args:
            remember: Keep the cookie after the browser closes; without it,
                a session cookie (no max_age).

        Returns:
            Dictionary of cookie parameters.
        """
        max_age = self.cookie_max_age or self.session_service.lifetime
        return {
            "max_age": int(max_age.total_seconds()) if remember else None,
            "secure": self.cookie_secure,
            "httponly": self.cookie_httponly,
            "samesite": self.cookie_samesite,
            "path": self.cookie_path,
            "domain": self.cookie_domain,
        }


# How recent a sign-in the fresh-login checks accept by default.
FRESH_LOGIN_MAX_AGE = timedelta(minutes=15)


def signed_in_within(session: SessionModel | None, max_age: timedelta) -> bool:
    """Whether the request's session started less than `max_age` ago.

    A session is created at sign-in, so its `created_at` is when the subject
    last gave their credentials; no session, no recent sign-in.
    """
    if session is None:
        return False
    return datetime.now(UTC) - ensure_utc(session.created_at) <= max_age


__all__ = [
    "FRESH_LOGIN_MAX_AGE",
    "AuthBackendBase",
    "SameSitePolicy",
    "SessionServiceProtocol",
    "SubjectLoader",
    "signed_in_within",
]
