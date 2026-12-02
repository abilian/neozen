"""Helper functions for NeoZen Starlette extension."""

from __future__ import annotations

import typing

from starlette.requests import Request
from starlette.responses import Response

from neozen.core.session import subject_stamp

from .backend import NeoZenBackend

if typing.TYPE_CHECKING:
    from neozen.core.subject import SubjectLike


def get_backend(request: Request) -> NeoZenBackend:
    """Get the NeoZen backend from request state.

    Args:
        request: The Starlette request

    Returns:
        The NeoZenBackend instance

    Raises:
        RuntimeError: If middleware is not configured
    """
    backend = getattr(request.state, "neozen_backend", None)
    if backend is None:
        msg = (
            "NeoZen backend not found in request.state. "
            "Did you forget to add NeoZenMiddleware?"
        )
        raise RuntimeError(msg)
    return backend


async def get_current_user(request: Request) -> SubjectLike | None:
    """Get the current authenticated user from request state.

    This function lazily loads the user from the session on first access.

    Args:
        request: The Starlette request

    Returns:
        The authenticated Subject or None if not authenticated

    Example:
        @app.route("/dashboard")
        async def dashboard(request: Request) -> Response:
            user = await get_current_user(request)
            if not user:
                return RedirectResponse("/login")
            return templates.TemplateResponse("dashboard.html", {"user": user})
    """
    # Check if already loaded
    if getattr(request.state, "neozen_user_loaded", False):
        return request.state.neozen_user

    # Mark as loaded
    request.state.neozen_user_loaded = True

    # Get session
    session = getattr(request.state, "neozen_session", None)
    if not session:
        request.state.neozen_user = None
        return None

    # Load user
    backend = get_backend(request)
    user = await backend.session_subject(session)  # None: password changed
    request.state.neozen_user = user
    return user


async def login_user(
    request: Request,
    response: Response,
    subject: SubjectLike,
    *,
    remember: bool = False,
) -> str:
    """Log in a user and set the session cookie.

    Args:
        request: The Starlette request
        response: The Starlette response (cookie will be set on this)
        subject: The Subject to log in
        remember: Keep the cookie after the browser closes

    Returns:
        The session token

    Example:
        @app.route("/login", methods=["POST"])
        async def login_submit(request: Request) -> Response:
            form = await request.form()
            subject = await authenticate(form["email"], form["password"])

            response = RedirectResponse("/dashboard", status_code=303)
            await login_user(request, response, subject)
            return response
    """
    backend = get_backend(request)

    # Get request info
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    # The session this one replaces ends now, not at its expiry.
    previous = request.cookies.get(backend.cookie_name)
    if previous:
        await backend.revoke_session(previous)

    # Create session, which ends if the password it was opened with changes
    token = await backend.create_session(
        subject_id=subject.id,
        ip_address=ip_address,
        user_agent=user_agent,
        password_stamp=subject_stamp(subject),
    )

    # Set cookie
    backend.set_session_cookie(response, token, remember=remember)

    # Update request state
    request.state.neozen_user = subject
    request.state.neozen_user_loaded = True

    return token


async def logout_user(request: Request, response: Response) -> None:
    """Log out the current user and clear the session cookie.

    Args:
        request: The Starlette request
        response: The Starlette response (cookie will be cleared on this)

    Example:
        @app.route("/logout", methods=["POST"])
        async def logout_submit(request: Request) -> Response:
            response = RedirectResponse("/", status_code=303)
            await logout_user(request, response)
            return response
    """
    backend = get_backend(request)

    # Revoke session if exists
    token = request.cookies.get(backend.cookie_name)
    if token:
        await backend.revoke_session(token)

    # Clear cookie
    backend.delete_session_cookie(response)

    # Update request state
    request.state.neozen_session = None
    request.state.neozen_user = None
    request.state.neozen_user_loaded = True


async def logout_other_sessions(request: Request, subject: SubjectLike) -> int:
    """Revoke every session of the signed-in user but the current one.

    Call it after the user changes their password, so a stolen session
    stops working: the current one then stands for the new password, as
    any other ends when the password it was opened with changes.

    Args:
        request: A request with a signed-in user
        subject: The signed-in user, with the password hash this request
            stored (or checked, if it changed none)

    Returns:
        The number of sessions revoked
    """
    session = getattr(request.state, "neozen_session", None)
    if session is None:
        msg = "logout_other_sessions needs a signed-in user."
        raise RuntimeError(msg)
    return await get_backend(request).keep_session(session, subject)


def is_authenticated(request: Request) -> bool:
    """Whether the request carries a valid NeoZen session.

    A quick check that loads no subject: a subject deactivated since the
    session began still counts. `login_required` and `get_current_user`
    load the subject; use them where that matters.

    Args:
        request: The request
    """
    return getattr(request.state, "neozen_session", None) is not None


__all__ = [
    "get_backend",
    "get_current_user",
    "is_authenticated",
    "login_user",
    "logout_user",
]
