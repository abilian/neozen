"""Admin authentication and authorization."""

from __future__ import annotations

import hashlib
from collections.abc import Collection
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any

from litestar import Request, Response
from litestar.connection import ASGIConnection
from litestar.exceptions import NotAuthorizedException, PermissionDeniedException
from litestar.handlers import BaseRouteHandler
from litestar.middleware import AbstractAuthenticationMiddleware, AuthenticationResult
from litestar.middleware.session.server_side import (
    ServerSideSessionBackend,
    ServerSideSessionConfig,
)
from litestar.status_codes import HTTP_303_SEE_OTHER
from litestar.types import Empty

from neozen.admin.services import AdminService
from neozen.core.authz.models import Permission, ScopeType, first_not_held
from neozen.storage import DoesNotExist
from neozen.storage.sqlalchemy.superadmins import SUPERUSER_ROLE, makes_superadmin

if TYPE_CHECKING:
    from litestar.types import Message, ScopeSession

    from neozen.admin.config import AdminConfig
    from neozen.storage.sqlalchemy.models import Subject


class AdminRole(Enum):
    """Admin console roles.

    SUPERADMIN (the ``superuser`` role) can do everything. ADMIN (the
    configured ``require_role``) manages users, sessions and groups, but
    can't define roles or touch superadmins and the ``superuser`` role.
    """

    SUPERADMIN = "superadmin"
    ADMIN = "admin"


@dataclass(frozen=True)
class AdminUser:
    """Authenticated admin user."""

    id: str
    email: str
    name: str
    role: AdminRole
    organization_id: str | None = None
    # Digest of the stored password hash: a password change ends the session.
    password_stamp: str = ""

    @property
    def is_superadmin(self) -> bool:
        """Check if user is superadmin."""
        return self.role == AdminRole.SUPERADMIN


def admin_role_for(role_names: Collection[str], require_role: str) -> AdminRole | None:
    """Map a subject's NeoZen role names to an admin console role.

    ``superuser`` grants SUPERADMIN and ``require_role`` grants ADMIN.
    Returns None when the subject may not use the admin console.
    """
    if SUPERUSER_ROLE in role_names:
        return AdminRole.SUPERADMIN
    if require_role in role_names:
        return AdminRole.ADMIN
    return None


def password_stamp(hashed_password: str | None) -> str:
    """A digest of the stored hash; it changes whenever the password does."""
    return hashlib.sha256((hashed_password or "").encode()).hexdigest()


async def admin_for_subject(
    service: AdminService, subject: Subject, require_role: str
) -> AdminUser | None:
    """The admin console identity of `subject`, or None if it has no access."""
    if not subject.is_active:
        return None
    # Only live, global grants open the console: a role on one team, or one
    # that has expired, doesn't.
    roles = await service.role_service.get_subject_roles(
        subject.id, scope_type=ScopeType.GLOBAL
    )
    role = admin_role_for({r.name for r in roles}, require_role)
    if role is None:
        return None
    return AdminUser(
        id=subject.id,
        email=subject.email,
        name=subject.username or subject.email,
        role=role,
        password_stamp=password_stamp(subject.hashed_password),
    )


# Session key for storing admin user
ADMIN_SESSION_KEY = "admin_user"
# Scope state keys: the request asks for a fresh session ID; the new ID
_ROTATE_SESSION_ID = "neozen_admin_rotate_session_id"
_NEW_SESSION_ID = "neozen_admin_new_session_id"


class RotatingSessionBackend(ServerSideSessionBackend):
    """Server-side sessions that get a fresh ID at login, and none if empty.

    Litestar keeps the ID from the incoming cookie for the life of a
    session, so an ID planted before login would stay valid after it
    (session fixation). `set_current_admin` flags the request, and the
    response then carries a new ID; the old entry is dropped.

    Litestar also stores an empty session, so each request without a cookie,
    signed in or not, would leave an entry.
    """

    def get_session_id(self, connection: ASGIConnection) -> str:
        new_id = connection.scope.get("state", {}).get(_NEW_SESSION_ID)
        return new_id or super().get_session_id(connection)

    async def store_in_message(
        self,
        scope_session: ScopeSession,
        message: Message,
        connection: ASGIConnection,
    ) -> None:
        state = connection.scope.setdefault("state", {})
        if state.pop(_ROTATE_SESSION_ID, False):
            store = self.config.get_store_from_app(connection.scope["app"])
            await self.delete(super().get_session_id(connection), store=store)
            state[_NEW_SESSION_ID] = self.generate_session_id()
        if not scope_session:
            if connection.cookies.get(self.config.key) in {None, "null"}:
                return
            scope_session = Empty  # its entry is dropped, its cookie "null"
        await super().store_in_message(scope_session, message, connection)


@dataclass
class RotatingSessionConfig(ServerSideSessionConfig):
    """`ServerSideSessionConfig` using `RotatingSessionBackend`."""

    _backend_class = RotatingSessionBackend


def get_current_admin(request: Request) -> AdminUser | None:
    """The admin that `AdminAuthMiddleware` verified for this request.

    None on routes excluded from authentication (login, logout, health).
    """
    user = request.scope.get("user")
    return user if isinstance(user, AdminUser) else None


def current_admin(request: Request) -> AdminUser:
    """The signed-in admin, on a route `AdminAuthMiddleware` guards."""
    admin = get_current_admin(request)
    if admin is None:  # an unguarded route asked: a bug, not a visitor
        raise NotAuthorizedException(detail="Not authenticated")
    return admin


def set_current_admin(request: Request, admin: AdminUser) -> None:
    """Log `admin` in: store its ID and give the session a fresh ID.

    Only the ID and the password stamp are kept; `AdminAuthMiddleware`
    reloads the subject and its roles on every request, and refuses the
    session once the password has changed.
    """
    request.session.clear()  # one identity per session: no one else's stays
    request.session[ADMIN_SESSION_KEY] = {
        "id": admin.id,
        "password_stamp": admin.password_stamp,
    }
    rotate_session_id(request)


def rotate_session_id(request: Request) -> None:
    """Give the session a fresh ID with this response: call it at every
    sign-in into the session, or an ID planted before it stays valid."""
    request.scope.setdefault("state", {})[_ROTATE_SESSION_ID] = True


def clear_current_admin(request: Request) -> None:
    """Clear current admin user from session.

    Args:
        request: The request object
    """
    # The whole session: an end user's sign-in in `neozen serve` too.
    request.session.clear()


def base_path(connection: ASGIConnection[Any, Any, Any, Any]) -> str:
    """Where the console is mounted: "" at the root of its host.

    The configured `mount_path`, else the ASGI `root_path` that a mount or
    a proxy sets. Every URL the console emits starts with it.
    """
    config: AdminConfig = connection.app.state.config
    return config.mount_path or connection.scope.get("root_path", "")


def redirect_to_login(connection: ASGIConnection[Any, Any, Any, Any]) -> Response:
    """Create redirect response to login page."""
    return Response(
        content=None,
        status_code=HTTP_303_SEE_OTHER,
        headers={"Location": f"{base_path(connection)}/login"},
    )


class AdminAuthMiddleware(AbstractAuthenticationMiddleware):
    """Middleware to authenticate admin users.

    Every route requires an authenticated admin unless its handler sets
    ``exclude_from_auth=True``. Unauthenticated requests raise
    ``NotAuthorizedException``; ``redirect_to_login_handler`` turns that
    into a redirect to the login page.
    """

    async def authenticate_request(
        self, connection: ASGIConnection
    ) -> AuthenticationResult:
        """Authenticate the request.

        Args:
            connection: The ASGI connection

        Returns:
            AuthenticationResult with user if authenticated
        """
        # Not authenticated: redirect_to_login_handler sends them to login.
        admin_data = connection.session.get(ADMIN_SESSION_KEY)
        if not admin_data:
            raise NotAuthorizedException(detail="Not authenticated")
        admin = await reload_admin(connection, admin_data)
        if admin is None:
            raise NotAuthorizedException(detail="Admin session ended")
        return AuthenticationResult(user=admin, auth=None)


async def reload_admin(
    connection: ASGIConnection, admin_data: dict[str, Any]
) -> AdminUser | None:
    """The session's admin as of now, or None if they may no longer be one.

    Deactivation and role changes apply at once, and a password changed
    since sign-in ends every other session.
    """
    state = connection.app.state
    async with state.session_factory() as session:
        service = AdminService(session, require_role=state.config.require_role)
        try:
            subject = await service.subject_repo.get_one_by(id=admin_data["id"])
        except DoesNotExist:
            return None
        admin = await admin_for_subject(service, subject, state.config.require_role)
    if admin is None or admin.password_stamp != admin_data.get("password_stamp"):
        return None
    return admin


def redirect_to_login_handler(
    request: Request, exc: NotAuthorizedException
) -> Response:
    """Exception handler sending unauthenticated admin requests to login.

    An HTMX request (a polled widget, say) gets ``HX-Redirect`` instead:
    HTMX would follow a 303 and swap the login page into the widget.
    """
    if request.headers.get("HX-Request") == "true":
        return Response(
            content=None,
            status_code=204,
            headers={"HX-Redirect": f"{base_path(request)}/login"},
        )
    return redirect_to_login(request)


SUPERADMIN_ONLY = "Only a superadmin can do this."


def require_superadmin(admin: AdminUser | None) -> None:
    """Refuse anyone but a superadmin."""
    if not (admin and admin.is_superadmin):
        raise PermissionDeniedException(SUPERADMIN_ONLY)


def superadmin_only(connection: ASGIConnection, _: BaseRouteHandler) -> None:
    """Route guard: superadmins only (defining roles and permissions)."""
    admin = connection.scope.get("user")
    require_superadmin(admin if isinstance(admin, AdminUser) else None)


async def require_power_over(
    service: AdminService, admin: AdminUser | None, subject_id: str
) -> None:
    """Refuse a plain admin's action on a superadmin's account.

    A role granting ``*:*`` makes one, whatever it is called.
    """
    for role in await service.get_subject_roles(subject_id):
        if makes_superadmin(role):
            require_superadmin(admin)


def require_superadmin_for_role(admin: AdminUser | None, role_name: str) -> None:
    """Only a superadmin grants or removes the ``superuser`` role."""
    if role_name == SUPERUSER_ROLE:
        require_superadmin(admin)


async def require_power_to_grant(
    service: AdminService,
    admin: AdminUser | None,
    role_name: str,
    *,
    to_take: bool = False,
) -> None:
    """Refuse a plain admin a role granting more than they hold themselves.

    Whatever it is called: a custom role with ``*:*`` is ``superuser`` in
    all but name. What they hold until a date is theirs to take, not to grant:
    the console grants without an end, to themselves for instance. An unknown
    role is left to the caller, which reports it.
    """
    require_superadmin_for_role(admin, role_name)
    if admin is None or admin.is_superadmin:
        return
    try:
        role = await service.get_role(role_name)
    except DoesNotExist:
        return
    held = [
        Permission.parse(permission)
        for mine in await service.role_service.roles_applying(
            admin.id, (), lasting=not to_take
        )
        for permission in mine.permissions
    ]
    wanted = map(Permission.parse, role.get_permissions_list())
    if (missing := first_not_held(wanted, held)) is not None:
        msg = f"Role '{role_name}' grants {missing}, which you don't hold."
        raise PermissionDeniedException(msg)


async def require_power_over_member(
    service: AdminService, admin: AdminUser | None, org_id: str, subject_id: str
) -> None:
    """Refuse a plain admin to end a membership whose roles they couldn't
    grant: they go with it."""
    for role_name in await service.roles_through(org_id, subject_id):
        await require_power_to_grant(service, admin, role_name, to_take=True)


async def require_power_over_organization(
    service: AdminService, admin: AdminUser | None, org_id: str
) -> None:
    """Refuse a plain admin to delete an organization, if they couldn't take
    all that goes with it: its groups' roles, those in it, and its members'."""
    for group in await service.list_groups(organization_id=org_id):
        await require_power_over_group(service, admin, group.id, to_take=True)
    for person in await service.organization_people(org_id):
        for role_name in person.roles:
            await require_power_to_grant(service, admin, role_name, to_take=True)
        if person.is_member:
            await require_power_over_member(service, admin, org_id, person.subject.id)


async def require_power_over_group(
    service: AdminService,
    admin: AdminUser | None,
    group_id: str,
    *,
    to_take: bool = False,
) -> None:
    """Refuse a plain admin a change to a group whose roles they couldn't
    grant: its members hold them, so adding one grants them.

    The group is locked first, so that a role given to it meanwhile waits.
    """
    await service.lock_group(group_id)
    for role in await service.get_group_roles(group_id):
        await require_power_to_grant(service, admin, role.name, to_take=to_take)


__all__ = [
    "ADMIN_SESSION_KEY",
    "SUPERUSER_ROLE",
    "AdminAuthMiddleware",
    "AdminRole",
    "AdminUser",
    "RotatingSessionBackend",
    "RotatingSessionConfig",
    "admin_for_subject",
    "admin_role_for",
    "base_path",
    "clear_current_admin",
    "current_admin",
    "get_current_admin",
    "password_stamp",
    "redirect_to_login",
    "redirect_to_login_handler",
    "reload_admin",
    "require_power_over",
    "require_power_over_group",
    "require_power_over_member",
    "require_power_over_organization",
    "require_power_to_grant",
    "require_superadmin",
    "require_superadmin_for_role",
    "rotate_session_id",
    "set_current_admin",
    "superadmin_only",
]
