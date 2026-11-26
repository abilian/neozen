"""Decorators for NeoZen Starlette extension."""

from __future__ import annotations

import typing
from collections.abc import Awaitable, Callable
from datetime import timedelta
from functools import wraps

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from neozen.web.auth.backend import FRESH_LOGIN_MAX_AGE, signed_in_within
from neozen.web.auth.permissions import holds_any_role, missing_permission
from neozen.web.auth.redirects import login_url_with_next
from neozen.web.auth.responses import forbidden_body, unauthorized_body

from .helpers import get_backend, get_current_user

# Type for async route handlers
RouteHandler = Callable[..., Awaitable[Response]]
Refusal = Callable[[Request], Awaitable[Response]]


async def _turn_away(
    request: Request, redirect_url: str | None, on_unauthorized: Refusal | None
) -> Response:
    """The answer to a visitor who isn't (or no longer) signed in."""
    if on_unauthorized is not None:
        return await on_unauthorized(request)
    if redirect_url is not None:
        # With a `next` to come back here after sign-in
        return RedirectResponse(
            login_url_with_next(redirect_url, request.url.path, request.url.query),
            status_code=303,
        )
    return JSONResponse(unauthorized_body(), status_code=401)


@typing.overload
def login_required(
    func: RouteHandler,
    *,
    redirect_url: str | None = None,
    on_unauthorized: Refusal | None = None,
) -> RouteHandler: ...


@typing.overload
def login_required(
    func: None = None,
    *,
    redirect_url: str | None = None,
    on_unauthorized: Refusal | None = None,
) -> Callable[[RouteHandler], RouteHandler]: ...


def login_required(
    func: RouteHandler | None = None,
    *,
    redirect_url: str | None = None,
    on_unauthorized: Refusal | None = None,
) -> RouteHandler | Callable[[RouteHandler], RouteHandler]:
    """Decorator to require authentication for a route.

    Args:
        func: The route handler (when used without parentheses)
        redirect_url: URL to redirect unauthenticated users (e.g., "/login")
        on_unauthorized: Custom async handler for unauthorized access

    Returns:
        Decorated route handler

    Examples:
        @app.route("/dashboard")
        @login_required
        async def dashboard(request: Request) -> Response:
            user = await get_current_user(request)
            return templates.TemplateResponse("dashboard.html", {"user": user})

        @app.route("/api/me")
        @login_required(on_unauthorized=lambda r: JSONResponse({"error": "Unauthorized"}, 401))
        async def api_me(request: Request) -> Response:
            user = await get_current_user(request)
            return JSONResponse({"id": user.id})

        @app.route("/profile")
        @login_required(redirect_url="/login")
        async def profile(request: Request) -> Response:
            ...
    """

    def decorator(f: RouteHandler) -> RouteHandler:
        @wraps(f)
        async def decorated_function(
            request: Request, *args: typing.Any, **kwargs: typing.Any
        ) -> Response:
            # The subject too, not just the session: it may have been deactivated.
            if await get_current_user(request) is None:
                return await _turn_away(request, redirect_url, on_unauthorized)

            return await f(request, *args, **kwargs)

        return decorated_function

    # Support both @login_required and @login_required()
    if func is not None:
        return decorator(func)
    return decorator


@typing.overload
def fresh_login_required(
    func: RouteHandler,
    *,
    redirect_url: str | None = None,
    on_unauthorized: Refusal | None = None,
    max_age: timedelta = FRESH_LOGIN_MAX_AGE,
) -> RouteHandler: ...


@typing.overload
def fresh_login_required(
    func: None = None,
    *,
    redirect_url: str | None = None,
    on_unauthorized: Refusal | None = None,
    max_age: timedelta = FRESH_LOGIN_MAX_AGE,
) -> Callable[[RouteHandler], RouteHandler]: ...


def fresh_login_required(
    func: RouteHandler | None = None,
    *,
    redirect_url: str | None = None,
    on_unauthorized: Refusal | None = None,
    max_age: timedelta = FRESH_LOGIN_MAX_AGE,
) -> RouteHandler | Callable[[RouteHandler], RouteHandler]:
    """Decorator to require a recent sign-in, for sensitive operations.

    Like `login_required`, but the session must have started less than
    ``max_age`` ago; an older one is sent to sign in again. The login page
    must then let a signed-in user sign in again.

    Example:
        @app.route("/change-password", methods=["POST"])
        @fresh_login_required(redirect_url="/login")
        async def change_password(request: Request) -> Response:
            ...
    """

    def decorator(f: RouteHandler) -> RouteHandler:
        @wraps(f)
        async def decorated_function(
            request: Request, *args: typing.Any, **kwargs: typing.Any
        ) -> Response:
            session = getattr(request.state, "neozen_session", None)
            if await get_current_user(request) is None or not signed_in_within(
                session, max_age
            ):
                return await _turn_away(request, redirect_url, on_unauthorized)

            return await f(request, *args, **kwargs)

        return decorated_function

    if func is not None:
        return decorator(func)
    return decorator


def roles_required(
    *roles: str,
    redirect_url: str | None = None,
    on_unauthorized: Refusal | None = None,
    on_forbidden: Refusal | None = None,
) -> Callable[[RouteHandler], RouteHandler]:
    """Decorator to require specific roles.

    Checks if the current user has at least one of the specified roles.

    Args:
        *roles: Role names - user must have at least one of these
        redirect_url: Where to sign in, for a visitor who isn't signed in
            (as `login_required`); without it, a 401
        on_unauthorized: Custom async handler for that visitor
        on_forbidden: Custom async handler for forbidden access (403)

    Returns:
        Decorated route handler

    Example:
        @app.route("/admin")
        @login_required
        @roles_required("admin", "superuser")
        async def admin_panel(request: Request) -> Response:
            return templates.TemplateResponse("admin.html", {})
    """

    def decorator(f: RouteHandler) -> RouteHandler:
        @wraps(f)
        async def decorated_function(
            request: Request, *args: typing.Any, **kwargs: typing.Any
        ) -> Response:
            user = await get_current_user(request)
            if user is None:
                return await _turn_away(request, redirect_url, on_unauthorized)

            held = await get_backend(request).subject_roles(
                request.state.neozen_session
            )
            if not holds_any_role(held, user, roles):
                if on_forbidden is not None:
                    return await on_forbidden(request)
                return JSONResponse(
                    forbidden_body("Insufficient permissions"), status_code=403
                )

            return await f(request, *args, **kwargs)

        return decorated_function

    return decorator


def permissions_required(
    *permissions: str,
    redirect_url: str | None = None,
    on_unauthorized: Refusal | None = None,
    on_forbidden: Refusal | None = None,
) -> Callable[[RouteHandler], RouteHandler]:
    """Decorator to require specific permissions.

    Checks if the current user has all of the specified permissions.

    Permission format: "resource:action" or "resource:action:scope"
    Examples: "user:read", "post:delete:own", "*:*" (superuser)

    Args:
        *permissions: Permission strings - user must have ALL of these
        redirect_url: Where to sign in, for a visitor who isn't signed in
            (as `login_required`); without it, a 401
        on_unauthorized: Custom async handler for that visitor
        on_forbidden: Custom async handler for forbidden access (403)

    Returns:
        Decorated route handler

    Example:
        @app.route("/users")
        @login_required
        @permissions_required("user:read")
        async def list_users(request: Request) -> Response:
            return JSONResponse({"users": [...]})

        @app.route("/users/{id}", methods=["DELETE"])
        @login_required
        @permissions_required("user:delete")
        async def delete_user(request: Request) -> Response:
            ...
    """

    def decorator(f: RouteHandler) -> RouteHandler:
        @wraps(f)
        async def decorated_function(
            request: Request, *args: typing.Any, **kwargs: typing.Any
        ) -> Response:
            user = await get_current_user(request)
            if user is None:
                return await _turn_away(request, redirect_url, on_unauthorized)

            held = await get_backend(request).subject_roles(
                request.state.neozen_session
            )
            missing = missing_permission(held, user, permissions)
            if missing:
                if on_forbidden is not None:
                    return await on_forbidden(request)
                return JSONResponse(
                    forbidden_body(f"Missing permission: {missing}"), status_code=403
                )

            return await f(request, *args, **kwargs)

        return decorated_function

    return decorator


__all__ = [
    "fresh_login_required",
    "login_required",
    "permissions_required",
    "roles_required",
]
