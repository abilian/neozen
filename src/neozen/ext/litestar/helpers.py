"""Helper functions for NeoZen Litestar extension."""

from __future__ import annotations

import typing

from litestar import Request, Response
from litestar.connection import ASGIConnection

from neozen.core.api_tokens import token_grant
from neozen.core.session import subject_stamp

from .middleware import session_token

if typing.TYPE_CHECKING:
    from neozen.core.authz.decision import TokenGrant
    from neozen.core.subject import SubjectLike

    from .config import NeoZenConfig


# Where `api_token_required` puts the subject it let in.
API_SUBJECT = "neozen_api_subject"


def api_token_subject(
    request: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
) -> SubjectLike:
    """The subject that `api_token_required` let in: the token's holder.

    With ``sessions=True``, the signed-in user when no token came.

    Raises:
        RuntimeError: Outside a route that `api_token_required` guards.
    """
    subject = request.scope.get("state", {}).get(API_SUBJECT)
    if subject is None:
        msg = "api_token_subject needs a route guarded by api_token_required."
        raise RuntimeError(msg)
    return subject


def api_token_grant(
    request: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
) -> TokenGrant | None:
    """What the API token that let the request in may be used for; None
    when a session let it in, or no token guard did.

    Pass it on to `AuthorizationService` (``token=``) when the handler
    checks a resource: a bound token reaches nothing outside its place.
    """
    state = request.scope.get("state", {})
    token = state.get("neozen_token")
    if token is None or state.get(API_SUBJECT) is None:
        return None
    return token_grant(token)


def get_config(
    request: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
) -> NeoZenConfig:
    """Get the NeoZen config from request state.

    Args:
        request: The Litestar request

    Returns:
        The NeoZenConfig instance

    Raises:
        RuntimeError: If plugin is not configured
    """
    config = request.scope.get("state", {}).get("neozen_config")
    if config is None:
        msg = (
            "NeoZen config not found in request state. "
            "Did you forget to add NeoZenPlugin?"
        )
        raise RuntimeError(msg)
    return config


async def get_current_user(
    request: ASGIConnection[typing.Any, typing.Any, typing.Any, typing.Any],
) -> SubjectLike | None:
    """Get the current authenticated user from request state.

    This function lazily loads the user from the session on first access.

    Args:
        request: The Litestar request

    Returns:
        The authenticated Subject or None if not authenticated

    Example:
        @get("/dashboard")
        async def dashboard(request: Request) -> Response:
            user = await get_current_user(request)
            if not user:
                return Redirect("/login")
            return Template("dashboard.html", context={"user": user})
    """
    state = request.scope.get("state", {})

    # Check if already loaded
    if state.get("neozen_user_loaded", False):
        return state.get("neozen_user")

    # Mark as loaded
    state["neozen_user_loaded"] = True

    # Get session
    session = state.get("neozen_session")
    if not session:
        state["neozen_user"] = None
        return None

    # Load user: none if the password changed since the sign-in
    config = get_config(request)
    user = await config.session_subject(session)
    state["neozen_user"] = user
    return user


async def login_user(
    request: Request[typing.Any, typing.Any, typing.Any],
    response: Response[typing.Any] | None,
    subject: SubjectLike,
    *,
    remember: bool = False,
) -> str:
    """Log in a user and set the session cookie.

    Args:
        request: The Litestar request
        response: The Litestar response (cookie will be set on this), or
            None for an API client, which gets the returned token and
            sends it as ``Authorization: Bearer <token>``
        subject: The Subject to log in
        remember: Keep the cookie after the browser closes

    Returns:
        The session token

    Example:
        @post("/login")
        async def login_submit(request: Request, data: LoginSchema) -> Response:
            subject = await authenticate(data.email, data.password)
            response = Redirect("/dashboard")
            await login_user(request, response, subject)
            return response
    """
    config = get_config(request)

    # Get request info
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    # The session this one replaces ends now, not at its expiry.
    previous = session_token(request.scope, config.cookie_name)
    if previous:
        await config.revoke_session(previous)

    # Create session, which ends if the password it was opened with changes
    token = await config.create_session(
        subject_id=subject.id,
        ip_address=ip_address,
        user_agent=user_agent,
        password_stamp=subject_stamp(subject),
    )

    if response is not None:
        config.set_session_cookie(response, token, remember=remember)

    # Update request state
    state = request.scope.get("state", {})
    state["neozen_user"] = subject
    state["neozen_user_loaded"] = True

    return token


async def logout_user(
    request: Request[typing.Any, typing.Any, typing.Any],
    response: Response[typing.Any],
) -> None:
    """Log out the current user and clear the session cookie.

    Args:
        request: The Litestar request
        response: The Litestar response (cookie will be cleared on this)

    Example:
        @post("/logout")
        async def logout_submit(request: Request) -> Response:
            response = Redirect("/")
            await logout_user(request, response)
            return response
    """
    config = get_config(request)

    # Revoke the session, whether its token came as a cookie or a header
    token = session_token(request.scope, config.cookie_name)
    if token:
        await config.revoke_session(token)

    # Clear cookie
    config.delete_session_cookie(response)

    # Update request state
    state = request.scope.get("state", {})
    state["neozen_session"] = None
    state["neozen_user"] = None
    state["neozen_user_loaded"] = True


async def logout_other_sessions(
    request: Request[typing.Any, typing.Any, typing.Any], subject: SubjectLike
) -> int:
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
    session = request.scope.get("state", {}).get("neozen_session")
    if session is None:
        msg = "logout_other_sessions needs a signed-in user."
        raise RuntimeError(msg)
    return await get_config(request).keep_session(session, subject)


def is_authenticated(request: Request[typing.Any, typing.Any, typing.Any]) -> bool:
    """Whether the request carries a valid NeoZen session.

    A quick check that loads no subject: a subject deactivated since the
    session began still counts. `login_required` and `get_current_user`
    load the subject; use them where that matters.

    Args:
        request: The request
    """
    state = request.scope.get("state", {})
    return state.get("neozen_session") is not None


__all__ = [
    "api_token_grant",
    "api_token_subject",
    "get_config",
    "get_current_user",
    "is_authenticated",
    "login_user",
    "logout_user",
]
