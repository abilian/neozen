"""Helper functions for NeoZen Flask extension."""

from __future__ import annotations

import contextlib
import typing

from flask import g, has_request_context, request
from flask.globals import app_ctx
from werkzeug.local import LocalProxy

from neozen.core.authz.models import Permission
from neozen.core.session import SessionError, subject_stamp
from neozen.core.sync import run_sync

from .extension import _get_neozen
from .mixins import AnonymousUser
from .signals import user_logged_in, user_logged_out

if typing.TYPE_CHECKING:
    from flask import Flask

    from neozen.core.authz.models import Role
    from neozen.core.subject import SubjectLike

    from .mixins import FlaskSubject


def _get_current_user() -> FlaskSubject | AnonymousUser:
    """Get the current user from request context.

    This function is called by the current_user proxy on each access.
    It lazily loads the user from the session.
    """
    if not has_request_context():
        return AnonymousUser()
    # Anything else that goes wrong here must not look like "signed out".
    return _get_neozen()._load_subject()


# LocalProxy for accessing current user
# This allows `current_user` to work like Flask-Login's current_user
current_user = typing.cast(
    "FlaskSubject | AnonymousUser", LocalProxy(_get_current_user)
)


def _app() -> Flask:
    """The application itself, as the sender of the signals (not its proxy)."""
    return app_ctx.app


def login_user(subject: SubjectLike, *, remember: bool = False) -> bool:
    """Log in a user by creating a NeoZen session.

    This function schedules a session to be created and a cookie to be set
    after the current request completes. The session is fresh: it starts
    now (see `fresh_login_required`).

    Args:
        subject: The authenticated Subject to log in
        remember: Keep the cookie after the browser closes, as long as
            `cookie_max_age` (default: the session's lifetime)

    Returns:
        True if login was scheduled successfully

    Example:
        @app.route("/login", methods=["POST"])
        def login():
            user = authenticate(request.form)
            if user:
                login_user(user, remember=True)
                return redirect(url_for("dashboard"))
            flash("Invalid credentials", "error")
            return render_template("login.html")
    """
    neozen = _get_neozen()
    state = neozen._get_state()

    if not state.session_service:
        msg = "SessionService not configured. Set session_service when initializing NeoZen."
        raise RuntimeError(msg)

    # Get request info for session
    ip_address = request.remote_addr
    user_agent = request.headers.get("User-Agent")

    # The session this one replaces ends now, not at its expiry.
    previous = request.cookies.get(neozen.cookie_name)
    if previous:
        with contextlib.suppress(SessionError):  # signed out already
            run_sync(state.session_service.revoke_session_by_token(previous))

    # Create session token
    # It ends if the password it was opened with changes.
    token = run_sync(
        state.session_service.create_session(
            subject_id=subject.id,
            ip_address=ip_address,
            user_agent=user_agent,
            password_stamp=subject_stamp(subject),
        )
    )

    # Store login info for after_request hook; without remember, the
    # cookie ends with the browser.
    max_age = None
    if remember:
        max_age = neozen.cookie_max_age or state.session_service.lifetime
    g._neozen_login_user = (subject, token, max_age)
    g._neozen_user = subject
    g._neozen_user_loaded = True

    user_logged_in.send(
        _app(),
        user=subject,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return True


def logout_user() -> bool:
    """Log out the current user by revoking their session.

    This function schedules the session to be revoked and the cookie
    to be cleared after the current request completes.

    Returns:
        True if logout was scheduled, False if no user was logged in

    Example:
        @app.route("/logout", methods=["POST"])
        @login_required
        def logout():
            logout_user()
            flash("You have been logged out.", "info")
            return redirect(url_for("index"))
    """
    neozen = _get_neozen()
    state = neozen._get_state()

    # Check if user is logged in
    session = getattr(g, "_neozen_session", None)
    if not session:
        return False

    # Revoke the session if we have a session service
    if state.session_service:
        token = request.cookies.get(neozen.cookie_name)
        if token:
            with contextlib.suppress(SessionError):
                run_sync(state.session_service.revoke_session_by_token(token))

    user_logged_out.send(
        _app(),
        user=_get_current_user(),
        ip_address=request.remote_addr,
        user_agent=request.headers.get("User-Agent"),
    )

    # Clear user from request context
    g._neozen_user = None
    g._neozen_session = None
    g._neozen_user_loaded = True
    g._neozen_logout = True
    g._neozen_login_user = None  # Cancel any pending login

    return True


def logout_other_sessions(subject: SubjectLike) -> int:
    """Revoke every session of the signed-in user but the current one.

    Call it after the user changes their password, so a stolen session
    stops working: the current one then stands for the new password, as
    any other ends when the password it was opened with changes.

    Args:
        subject: The signed-in user, with the password hash this request
            stored (or checked, if it changed none)

    Returns:
        The number of sessions revoked
    """
    session = g.get("_neozen_session")
    if session is None:
        msg = "logout_other_sessions needs a signed-in user."
        raise RuntimeError(msg)
    if subject.id != session.subject_id:
        msg = "logout_other_sessions takes the signed-in user."
        raise ValueError(msg)
    neozen = _get_neozen()
    sessions = neozen._get_state().session_service
    assert sessions is not None  # the current session came from it
    revoked = run_sync(
        sessions.revoke_all_sessions(
            session.subject_id, except_token_hash=session.token_hash
        )
    )
    # Not read again: see `AuthBackendBase.keep_session`.
    stamp = subject_stamp(subject)
    if stamp is not None:
        run_sync(sessions.stamp_session(session.token_hash, stamp))
    return revoked


def confirm_login(*, remember: bool = False) -> None:
    """Replace the signed-in user's session with a fresh one.

    Call it once the user has given their credentials again, before a
    sensitive operation: `fresh_login_required` counts from the start of
    the session, and this one starts now.

    Raises:
        RuntimeError: Nobody is signed in.
    """
    subject = _get_current_user()
    if g.get("_neozen_session") is None or isinstance(subject, AnonymousUser):
        msg = "confirm_login needs a signed-in user."
        raise RuntimeError(msg)
    logout_user()
    login_user(subject, remember=remember)


def _signed_in_subject_id() -> str | None:
    """The NeoZen subject id of the request's user, whatever the user model."""
    if (session := g.get("_neozen_session")) is not None:
        return session.subject_id
    if (login := g.get("_neozen_login_user")) is not None:
        return login[0].id
    return None


def _subject_roles() -> list[Role]:
    """The signed-in subject's roles, loaded once per request."""
    roles = _get_neozen().role_service
    if roles is None:
        msg = "No role service: pass role_service= when initializing NeoZen."
        raise RuntimeError(msg)
    subject_id = _signed_in_subject_id()
    if subject_id is None:
        return []
    cached = g.get("_neozen_roles")
    if cached is None or cached[0] != subject_id:
        cached = (subject_id, run_sync(roles.get_roles(subject_id)))
        g._neozen_roles = cached
    return cached[1]


def has_role(name: str) -> bool:
    """Whether the signed-in subject holds the role ``name``.

    Asks the extension's ``role_service``, once per request whatever the
    number of checks, so a host's ``User.has_role`` can delegate to it.
    """
    return any(role.name == name for role in _subject_roles())


def has_permission(permission: str) -> bool:
    """Whether one of the signed-in subject's roles grants ``permission``.

    Format: "resource:action" or "resource:action:scope". Like `has_role`,
    it needs the extension's ``role_service``.
    """
    required = Permission.parse(permission)
    return any(role.has_permission(required) for role in _subject_roles())


def is_authenticated() -> bool:
    """Check if the current user is authenticated.

    Returns:
        True if a user is logged in, False otherwise

    Example:
        if is_authenticated():
            return redirect(url_for("dashboard"))
    """
    return _get_current_user().is_authenticated


__all__ = [
    "confirm_login",
    "current_user",
    "has_permission",
    "has_role",
    "is_authenticated",
    "login_user",
    "logout_user",
]
