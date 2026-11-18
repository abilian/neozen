"""Guards for NeoZen Litestar extension."""

from __future__ import annotations

import typing
from datetime import timedelta

from litestar.connection import ASGIConnection
from litestar.exceptions import NotAuthorizedException, PermissionDeniedException
from litestar.handlers import BaseRouteHandler

from neozen.web.auth.backend import FRESH_LOGIN_MAX_AGE, signed_in_within
from neozen.web.auth.permissions import holds_any_role, missing_permission
from neozen.web.auth.redirects import login_url_with_next

from .helpers import get_config, get_current_user

if typing.TYPE_CHECKING:
    from neozen.core.authz.models import Role

    from .config import NeoZenConfig


class AuthenticationRequiredError(NotAuthorizedException):
    """Exception raised when authentication is required.

    This exception includes redirect information that can be used by
    an exception handler to redirect unauthenticated users.

    Attributes:
        redirect_to: The URL to redirect to (if redirect was requested)
    """

    def __init__(
        self,
        detail: str = "Authentication required",
        redirect_to: str | None = None,
    ) -> None:
        super().__init__(detail=detail)
        self.redirect_to = redirect_to


class LoginRequiredGuard:
    """Guard that requires authentication.

    This guard checks if the user is authenticated and raises
    AuthenticationRequiredError if not. The error includes redirect
    information that can be used by an exception handler.

    `NeoZenPlugin` turns the error into a redirect to the login page, or
    a 401 for ``redirect=False``; an app can register its own handler for
    AuthenticationRequiredError instead.

    Example:
        @get("/dashboard", guards=[LoginRequiredGuard()])
        async def dashboard(current_user: CurrentUser) -> Template:
            return Template("dashboard.html", context={"user": current_user})

        @get("/api/me", guards=[LoginRequiredGuard(redirect=False)])
        async def api_me(current_user: CurrentUser) -> dict:
            return {"id": current_user.id}
    """

    __slots__ = ("redirect", "scopes")

    def __init__(
        self,
        *,
        redirect: bool = True,
        scopes: list[str] | None = None,
    ) -> None:
        """Initialize guard.

        Args:
            redirect: Include redirect URL in exception (default True)
            scopes: Required permission scopes (future use)
        """
        self.redirect = redirect
        self.scopes = scopes or []

    async def __call__(
        self,
        connection: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
        _: BaseRouteHandler,
    ) -> None:
        """Check if user is authenticated.

        Args:
            connection: The ASGI connection
            _: The route handler (unused)

        Raises:
            AuthenticationRequiredError: If user is not authenticated
        """
        # The subject too, not just the session: it may have been deactivated.
        if await get_current_user(connection) is None:
            raise self._refusal(connection)

    def _refusal(
        self,
        connection: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
    ) -> AuthenticationRequiredError:
        """The error sending this request to sign in, then back here."""
        redirect_to = None
        if self.redirect:
            config: NeoZenConfig | None = connection.scope.get("state", {}).get(
                "neozen_config"
            )
            login_path = config.login_path if config else "/login"
            if login_path:
                redirect_to = login_url_with_next(
                    login_path, connection.url.path, connection.url.query
                )
        return AuthenticationRequiredError(
            detail="Authentication required",
            redirect_to=redirect_to,
        )


class FreshLoginRequiredGuard(LoginRequiredGuard):
    """Guard that requires a recent sign-in, for sensitive operations.

    Like `LoginRequiredGuard`, but the session must have started less than
    ``max_age`` ago; an older one is sent to sign in again, and back. The
    login page must then let a signed-in user sign in again.

    Example:
        @post("/settings/delete", guards=[fresh_login_required()])
        async def delete_project(...) -> Redirect: ...
    """

    __slots__ = ("max_age",)

    def __init__(
        self, *, max_age: timedelta = FRESH_LOGIN_MAX_AGE, redirect: bool = True
    ) -> None:
        super().__init__(redirect=redirect)
        self.max_age = max_age

    async def __call__(
        self,
        connection: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
        _: BaseRouteHandler,
    ) -> None:
        """Refuse an anonymous request, or one signed in too long ago.

        Raises:
            AuthenticationRequiredError: Not signed in, or not recently.
        """
        await super().__call__(connection, _)
        session = connection.scope.get("state", {}).get("neozen_session")
        if not signed_in_within(session, self.max_age):
            raise self._refusal(connection)


def fresh_login_required(
    *, max_age: timedelta = FRESH_LOGIN_MAX_AGE, redirect: bool = True
) -> FreshLoginRequiredGuard:
    """Create a guard requiring a sign-in less than `max_age` old."""
    return FreshLoginRequiredGuard(max_age=max_age, redirect=redirect)


def login_required(
    *,
    redirect: bool = True,
    scopes: list[str] | None = None,
) -> LoginRequiredGuard:
    """Create a login required guard.

    This is a convenience function to create a LoginRequiredGuard.

    Args:
        redirect: Redirect to login page if unauthorized (default True)
        scopes: Required permission scopes (future use)

    Returns:
        A LoginRequiredGuard instance

    Example:
        @get("/dashboard", guards=[login_required()])
        async def dashboard(current_user: CurrentUser) -> Template:
            return Template("dashboard.html", context={"user": current_user})

        @get("/api/me", guards=[login_required(redirect=False)])
        async def api_me(current_user: CurrentUser) -> dict:
            return {"id": current_user.id}
    """
    return LoginRequiredGuard(redirect=redirect, scopes=scopes)


async def _subject_roles(
    connection: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
) -> list[Role] | None:
    """The signed-in subject's roles, or None without a role service."""
    session = connection.scope.get("state", {}).get("neozen_session")
    return await get_config(connection).subject_roles(session)


class PermissionDeniedError(PermissionDeniedException):
    """Exception raised when a permission check fails.

    Attributes:
        permission: The permission that was required
    """

    def __init__(
        self,
        permission: str,
        detail: str = "Permission denied",
    ) -> None:
        super().__init__(detail=detail)
        self.permission = permission


class RolesRequiredGuard(LoginRequiredGuard):
    """Guard that requires specific roles.

    Checks if the user has at least one of the specified roles. A visitor
    who isn't signed in is sent to sign in, as by `LoginRequiredGuard`.

    Example:
        @get("/admin", guards=[RolesRequiredGuard("admin", "superuser")])
        async def admin_panel(current_user: CurrentUser) -> Template:
            return Template("admin.html", context={"user": current_user})
    """

    __slots__ = ("roles",)

    def __init__(self, *roles: str, redirect: bool = True) -> None:
        """Initialize guard.

        Args:
            *roles: Role names - user must have at least one of these
            redirect: Send a visitor who isn't signed in to the login page
                (default), or answer 401
        """
        super().__init__(redirect=redirect)
        self.roles = roles

    async def __call__(
        self,
        connection: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
        _: BaseRouteHandler,
    ) -> None:
        """Check if user has required roles.

        Args:
            connection: The ASGI connection
            _: The route handler (unused)

        Raises:
            AuthenticationRequiredError: If user is not authenticated
            PermissionDeniedError: If user lacks required roles
        """
        user = await get_current_user(connection)
        if user is None:
            raise self._refusal(connection)

        held = await _subject_roles(connection)
        if not holds_any_role(held, user, self.roles):
            raise PermissionDeniedError(
                permission=f"roles:{','.join(self.roles)}",
                detail="Insufficient permissions",
            )


class PermissionsRequiredGuard(LoginRequiredGuard):
    """Guard that requires specific permissions.

    Checks if the user has all of the specified permissions. A visitor
    who isn't signed in is sent to sign in, as by `LoginRequiredGuard`.

    Permission format: "resource:action" or "resource:action:scope"
    Examples: "user:read", "post:delete:own", "*:*" (superuser)

    Example:
        @get("/users", guards=[PermissionsRequiredGuard("user:read")])
        async def list_users(current_user: CurrentUser) -> list[dict]:
            return [...]

        @delete("/users/{id}", guards=[PermissionsRequiredGuard("user:delete")])
        async def delete_user(id: str) -> None:
            ...
    """

    __slots__ = ("permissions",)

    def __init__(self, *permissions: str, redirect: bool = True) -> None:
        """Initialize guard.

        Args:
            *permissions: Permission strings - user must have ALL of these
            redirect: Send a visitor who isn't signed in to the login page
                (default), or answer 401
        """
        super().__init__(redirect=redirect)
        self.permissions = permissions

    async def __call__(
        self,
        connection: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
        _: BaseRouteHandler,
    ) -> None:
        """Check if user has required permissions.

        Args:
            connection: The ASGI connection
            _: The route handler (unused)

        Raises:
            AuthenticationRequiredError: If user is not authenticated
            PermissionDeniedError: If user lacks required permissions
        """
        user = await get_current_user(connection)
        if user is None:
            raise self._refusal(connection)

        held = await _subject_roles(connection)
        missing = missing_permission(held, user, self.permissions)
        if missing:
            raise PermissionDeniedError(
                permission=missing,
                detail=f"Missing permission: {missing}",
            )


def roles_required(*roles: str, redirect: bool = True) -> RolesRequiredGuard:
    """Create a roles required guard.

    Convenience function to create a RolesRequiredGuard.

    Args:
        *roles: Role names - user must have at least one of these
        redirect: Send an anonymous visitor to sign in; False for an API,
            which then gets a 401.

    Returns:
        A RolesRequiredGuard instance

    Example:
        @get("/admin", guards=[roles_required("admin", "superuser")])
        async def admin_panel(current_user: CurrentUser) -> Template:
            return Template("admin.html", context={"user": current_user})
    """
    return RolesRequiredGuard(*roles, redirect=redirect)


def permissions_required(
    *permissions: str, redirect: bool = True
) -> PermissionsRequiredGuard:
    """Create a permissions required guard.

    Convenience function to create a PermissionsRequiredGuard.

    Args:
        *permissions: Permission strings - user must have ALL of these
        redirect: Send an anonymous visitor to sign in; False for an API,
            which then gets a 401.

    Returns:
        A PermissionsRequiredGuard instance

    Example:
        @get("/users", guards=[permissions_required("user:read")])
        async def list_users(current_user: CurrentUser) -> list[dict]:
            return [...]
    """
    return PermissionsRequiredGuard(*permissions, redirect=redirect)


__all__ = [
    "AuthenticationRequiredError",
    "FreshLoginRequiredGuard",
    "LoginRequiredGuard",
    "PermissionDeniedError",
    "PermissionsRequiredGuard",
    "RolesRequiredGuard",
    "fresh_login_required",
    "login_required",
    "permissions_required",
    "roles_required",
]
