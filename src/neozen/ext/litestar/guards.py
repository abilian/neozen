"""Guards for NeoZen Litestar extension."""

from __future__ import annotations

import typing
from datetime import timedelta

from litestar.connection import ASGIConnection
from litestar.exceptions import (
    HTTPException,
    NotAuthorizedException,
    PermissionDeniedException,
)
from litestar.handlers import BaseRouteHandler

from neozen.core.api_tokens import ApiTokenModel, token_grant, token_scopes
from neozen.core.authz.models import Permission
from neozen.web.auth.backend import FRESH_LOGIN_MAX_AGE, signed_in_within
from neozen.web.auth.permissions import holds_any_role
from neozen.web.auth.redirects import login_url_with_next

from .helpers import API_SUBJECT, get_config, get_current_user
from .middleware import bearer_token

if typing.TYPE_CHECKING:
    from litestar import Litestar

    from neozen.core.authz.models import Role
    from neozen.core.subject import SubjectLike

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

    __slots__ = ("redirect",)

    def __init__(
        self,
        *,
        redirect: bool = True,
    ) -> None:
        """Initialize guard.

        Args:
            redirect: Include redirect URL in exception (default True)
        """
        self.redirect = redirect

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
) -> LoginRequiredGuard:
    """Create a login required guard.

    This is a convenience function to create a LoginRequiredGuard.

    Args:
        redirect: Redirect to login page if unauthorized (default True)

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
    return LoginRequiredGuard(redirect=redirect)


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

    __slots__ = ("permissions", "tokens")

    def __init__(
        self, *permissions: str, redirect: bool = True, tokens: bool = False
    ) -> None:
        """Initialize guard.

        Args:
            *permissions: Permission strings - user must have ALL of these
            redirect: Send a visitor who isn't signed in to the login page
                (default), or answer 401
            tokens: Let in a personal API token too, when its holder holds
                each permission globally and one of its scopes grants it. A
                token bound to a project or an organization is refused: the
                route names no place, so check it in the handler, with
                `api_token_required` and `api_token_grant`. A signed-in session still gets
                in as before, so the route stays under the application's
                CSRF check. The handler finds either one's subject with
                `api_token_subject`.
        """
        super().__init__(redirect=redirect)
        self.permissions = permissions
        self.tokens = tokens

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
            ApiTokenRefusedError: With `tokens`, as `api_token_required`
                refuses; 403 ``insufficient_scope`` when the token's scopes
                lack a permission
        """
        if self.tokens and (holder := await _token_holder(connection)) is not None:
            await self._check_token(connection, *holder)
            return
        user = await get_current_user(connection)
        if user is None:
            if self.tokens and bearer_token(connection.scope) is not None:
                raise ApiTokenRefusedError(401, "invalid_token", "Invalid API token")
            raise self._refusal(connection)

        session = connection.scope.get("state", {}).get("neozen_session")
        missing = await get_config(connection).missing_permission(
            session, user, self.permissions
        )
        if missing:
            raise PermissionDeniedError(
                permission=missing,
                detail=f"Missing permission: {missing}",
            )
        if self.tokens:
            connection.scope["state"][API_SUBJECT] = user

    async def _check_token(
        self,
        connection: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
        token: ApiTokenModel,
        subject: SubjectLike,
    ) -> None:
        grant = token_grant(token)
        if grant.bound is not None:
            raise ApiTokenRefusedError(
                403,
                "insufficient_scope",
                "The API token is bound to a project or an organization",
                scopes=self.permissions,
            )
        missing = await get_config(connection).token_missing_permission(
            token.subject_id, subject, grant, self.permissions
        )
        if missing is not None and not grant.permits(Permission.parse(missing)):
            raise ApiTokenRefusedError(
                403,
                "insufficient_scope",
                "The API token lacks a scope",
                scopes=(missing,),
            )
        if missing is not None:
            raise PermissionDeniedError(
                permission=missing, detail=f"Missing permission: {missing}"
            )
        connection.scope["state"][API_SUBJECT] = subject


async def _token_holder(
    connection: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
) -> tuple[ApiTokenModel, SubjectLike] | None:
    """The request's API token and its holder; None without a valid token.

    Raises:
        ApiTokenRefusedError: 400 for a token in the URL, 401 for a token
            whose holder isn't loaded
    """
    if "access_token" in connection.query_params:
        raise ApiTokenRefusedError(
            400,
            "invalid_request",
            "Send the token in the Authorization header, not the URL",
        )
    token = connection.scope["state"].get("neozen_token")
    if token is None:
        return None
    subject = await get_config(connection).get_subject(token.subject_id)
    if subject is None:
        raise ApiTokenRefusedError(401, "invalid_token", "Invalid API token")
    return token, subject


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
    *permissions: str, redirect: bool = True, tokens: bool = False
) -> PermissionsRequiredGuard:
    """Create a permissions required guard.

    Convenience function to create a PermissionsRequiredGuard.

    Args:
        *permissions: Permission strings - user must have ALL of these
        redirect: Send an anonymous visitor to sign in; False for an API,
            which then gets a 401.
        tokens: Let in a personal API token too (`PermissionsRequiredGuard`)

    Returns:
        A PermissionsRequiredGuard instance

    Example:
        @get("/users", guards=[permissions_required("user:read")])
        async def list_users(current_user: CurrentUser) -> list[dict]:
            return [...]

        @post("/api/issues", guards=[permissions_required("issue:write", tokens=True)])
        async def open_issue(request: Request) -> dict:
            holder = api_token_subject(request)
            ...
    """
    return PermissionsRequiredGuard(*permissions, redirect=redirect, tokens=tokens)


class ApiTokenRefusedError(HTTPException):
    """A request that `api_token_required` refuses, as RFC 6750 says.

    `NeoZenPlugin` answers it with its status, its ``WWW-Authenticate``
    header and a JSON body, never a redirect to the login page.

    Attributes:
        error: RFC 6750's error code; None when no token was sent.
    """

    def __init__(
        self,
        status_code: int,
        error: str | None,
        detail: str,
        *,
        scopes: tuple[str, ...] = (),
    ) -> None:
        challenge = "Bearer"
        if error is not None:
            challenge += f' error="{error}"'
        if scopes:
            challenge += f', scope="{" ".join(scopes)}"'
        super().__init__(
            detail=detail,
            status_code=status_code,
            headers={"WWW-Authenticate": challenge},
        )
        self.error = error


class ApiTokenGuard:
    """Let in a personal API token with the route's scopes, and only it.

    Nothing else lets a token in: `login_required`, the role, permission
    and fresh-login guards, and `get_current_user` ignore tokens. So a
    leaked token opens these routes alone. The route then checks the
    holder's rights, from `api_token_subject`, as for anyone.

    A token in the query string is refused: URLs end up in logs.
    """

    __slots__ = ("scopes", "sessions")

    def __init__(self, *scopes: str, sessions: bool = False) -> None:
        """A guard asking for all of `scopes`.

        Args:
            *scopes: The application's own names, among the token's.
            sessions: Let a signed-in session in too, without scopes, for
                an API that the application's own pages call. Such a route
                must stay under the application's CSRF check.
        """
        self.scopes = scopes
        self.sessions = sessions

    async def __call__(
        self,
        connection: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
        _: BaseRouteHandler,
    ) -> None:
        """Let the request in, or refuse it.

        Raises:
            ApiTokenRefusedError: 400 for a token in the URL, 401 without a
                valid token or with one whose subject isn't loaded, 403
                without the scopes.
        """
        state = connection.scope["state"]
        if (holder := await _token_holder(connection)) is not None:
            token, subject = holder
            if not set(self.scopes) <= token_scopes(token):
                raise ApiTokenRefusedError(
                    403,
                    "insufficient_scope",
                    "The API token lacks a scope",
                    scopes=self.scopes,
                )
            state[API_SUBJECT] = subject
            return
        if self.sessions and (user := await get_current_user(connection)) is not None:
            state[API_SUBJECT] = user
            return
        if bearer_token(connection.scope) is None:
            raise ApiTokenRefusedError(401, None, "An API token is required")
        raise ApiTokenRefusedError(401, "invalid_token", "Invalid API token")


def api_token_required(*scopes: str, sessions: bool = False) -> ApiTokenGuard:
    """A guard letting in a personal API token with all of `scopes`.

    Example:
        @get("/api/reports", guards=[api_token_required("reports:read")])
        async def reports(request: Request) -> list[dict]:
            subject = api_token_subject(request)
            ...
    """
    return ApiTokenGuard(*scopes, sessions=sessions)


def permissions_asked(app: Litestar) -> frozenset[str]:
    """The permissions the guards of `app` ask for, on every route and
    layer: to check in a test that the roles grant each one
    (`neozen.core.authz.testing.ungranted`), and catch ``project:raed``."""
    return frozenset(
        permission
        for route in app.routes
        for handler in getattr(route, "route_handlers", ())
        for guard in handler.resolve_guards()
        if isinstance(guard, PermissionsRequiredGuard)
        for permission in guard.permissions
    )


__all__ = [
    "ApiTokenGuard",
    "ApiTokenRefusedError",
    "AuthenticationRequiredError",
    "FreshLoginRequiredGuard",
    "LoginRequiredGuard",
    "PermissionDeniedError",
    "PermissionsRequiredGuard",
    "RolesRequiredGuard",
    "api_token_required",
    "fresh_login_required",
    "login_required",
    "permissions_asked",
    "permissions_required",
    "roles_required",
]
