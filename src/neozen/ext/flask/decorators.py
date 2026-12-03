"""Decorators for NeoZen Flask extension.

Each works on sync and ``async def`` views alike.
"""

from __future__ import annotations

import inspect
import typing
from functools import wraps

from flask import abort, g, jsonify

from neozen.core.authz.models import ANONYMOUS
from neozen.web.auth.backend import FRESH_LOGIN_MAX_AGE, signed_in_within
from neozen.web.auth.permissions import holds_any_role, missing_permission
from neozen.web.auth.responses import unauthorized_body

from .extension import _get_neozen
from .helpers import (
    _get_current_user,
    _signed_in_subject_id,
    _subject_roles,
    current_user,
)

if typing.TYPE_CHECKING:
    from collections.abc import Callable
    from datetime import timedelta

    from flask.typing import ResponseReturnValue

    from neozen.core.authz.models import Role

    type Refusal = Callable[[], ResponseReturnValue | None]


def _guard[V: Callable[..., typing.Any]](view: V, refusal: Refusal) -> V:
    """Wrap ``view``: answer with ``refusal()`` when it returns a response."""
    if inspect.iscoroutinefunction(view):

        @wraps(view)
        async def async_view(*args: typing.Any, **kwargs: typing.Any) -> typing.Any:
            if (response := refusal()) is not None:
                return response
            return await view(*args, **kwargs)

        return typing.cast("V", async_view)

    @wraps(view)
    def sync_view(*args: typing.Any, **kwargs: typing.Any) -> typing.Any:
        if (response := refusal()) is not None:
            return response
        return view(*args, **kwargs)

    return typing.cast("V", sync_view)


def _signed_in() -> bool:
    return current_user.is_authenticated


def _held_roles() -> list[Role] | None:
    """The subject's roles from the role service, or None without one."""
    return _subject_roles() if _get_neozen().role_service is not None else None


def _turn_away(*, redirect: bool) -> ResponseReturnValue:
    """The answer to a visitor who isn't (or no longer) signed in."""
    if redirect:
        return _get_neozen().handle_unauthorized()
    return jsonify(unauthorized_body()), 401


@typing.overload
def login_required[V: Callable[..., typing.Any]](
    func: V, *, redirect: bool = True
) -> V: ...


@typing.overload
def login_required[V: Callable[..., typing.Any]](
    func: None = None, *, redirect: bool = True
) -> Callable[[V], V]: ...


def login_required[V: Callable[..., typing.Any]](
    func: V | None = None,
    *,
    redirect: bool = True,
) -> V | Callable[[V], V]:
    """Decorator to require authentication for a view.

    Args:
        func: The view function (when used without arguments)
        redirect: If True (default), redirect to login_view.
                  If False, return a 401 JSON response (for APIs).

    Examples:
        @app.route("/dashboard")
        @login_required
        def dashboard():
            return render_template("dashboard.html")

        @app.route("/api/me")
        @login_required(redirect=False)
        async def api_me():
            return jsonify({"id": current_user.id})
    """

    def refusal() -> ResponseReturnValue | None:
        return None if _signed_in() else _turn_away(redirect=redirect)

    def decorator(view: V) -> V:
        return _guard(view, refusal)

    return decorator(func) if func is not None else decorator


@typing.overload
def fresh_login_required[V: Callable[..., typing.Any]](
    func: V, *, redirect: bool = True, max_age: timedelta = FRESH_LOGIN_MAX_AGE
) -> V: ...


@typing.overload
def fresh_login_required[V: Callable[..., typing.Any]](
    func: None = None,
    *,
    redirect: bool = True,
    max_age: timedelta = FRESH_LOGIN_MAX_AGE,
) -> Callable[[V], V]: ...


def fresh_login_required[V: Callable[..., typing.Any]](
    func: V | None = None,
    *,
    redirect: bool = True,
    max_age: timedelta = FRESH_LOGIN_MAX_AGE,
) -> V | Callable[[V], V]:
    """Decorator to require a recent sign-in, for sensitive operations.

    Like `login_required`, but the session must have started less than
    ``max_age`` ago; an older one is sent to sign in again.

    Example:
        @app.route("/change-password", methods=["POST"])
        @fresh_login_required
        def change_password():
            ...
    """

    def refusal() -> ResponseReturnValue | None:
        fresh = _signed_in() and signed_in_within(g.get("_neozen_session"), max_age)
        return None if fresh else _turn_away(redirect=redirect)

    def decorator(view: V) -> V:
        return _guard(view, refusal)

    return decorator(func) if func is not None else decorator


def roles_required[V: Callable[..., typing.Any]](
    *roles: str, redirect: bool = True
) -> Callable[[V], V]:
    """Decorator to require at least one of ``roles``.

    With the extension's ``role_service``, the roles are the signed-in
    subject's in NeoZen; without it, the user object's `has_role` method or
    `roles` attribute, listing role names. A user without them gets the
    app's 403 (``abort(403)``). Anonymous visitors are sent to sign in,
    or get a 401 with ``redirect=False`` (an API).

    Example:
        @app.route("/admin")
        @roles_required("admin", "superuser")
        def admin_panel():
            return render_template("admin.html")
    """

    def refusal() -> ResponseReturnValue | None:
        if not _signed_in():
            return _turn_away(redirect=redirect)
        if not holds_any_role(_held_roles(), _get_current_user(), roles):
            abort(403)
        return None

    def decorator(view: V) -> V:
        return _guard(view, refusal)

    return decorator


def permissions_required[V: Callable[..., typing.Any]](
    *permissions: str, redirect: bool = True
) -> Callable[[V], V]:
    """Decorator to require all of ``permissions``.

    With the extension's ``role_service``, the permissions are those of
    the signed-in subject's roles in NeoZen; without it, the user object
    must have a `permissions` attribute or a `has_permission` method.
    Format: "resource:action" or "resource:action:scope", e.g.
    "user:read", "*:*". A user without them gets the app's 403
    (``abort(403)``). Anonymous visitors are sent to sign in, or get a 401
    with ``redirect=False`` (an API).

    Example:
        @app.route("/users/<id>", methods=["DELETE"])
        @permissions_required("user:delete")
        def delete_user(id):
            ...
    """

    def refusal() -> ResponseReturnValue | None:
        if not _signed_in():
            return _turn_away(redirect=redirect)
        missing = missing_permission(
            _held_roles(),
            _get_current_user(),
            permissions,
            subject_id=_signed_in_subject_id() or ANONYMOUS,
            policies=_get_neozen().policies,
        )
        if missing:
            abort(403)
        return None

    def decorator(view: V) -> V:
        return _guard(view, refusal)

    return decorator


__all__ = [
    "FRESH_LOGIN_MAX_AGE",
    "fresh_login_required",
    "login_required",
    "permissions_required",
    "roles_required",
]
