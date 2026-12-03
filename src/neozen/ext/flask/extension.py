"""NeoZen Flask extension."""

from __future__ import annotations

import inspect
import typing
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import timedelta

from flask import Flask, Response, flash, g, redirect, request, url_for

from neozen.core.session import SessionError, stamp_holds
from neozen.core.sync import run_sync
from neozen.web.auth.backend import SessionServiceProtocol, SubjectRolesProtocol
from neozen.web.auth.redirects import login_url_with_next

from .mixins import AnonymousUser

if typing.TYPE_CHECKING:
    from flask.typing import ResponseReturnValue

    from neozen.core.authz.policy import Policy

    from .mixins import FlaskSubject


# Type for the subject loader callback
SubjectLoader = Callable[[str], "FlaskSubject | None"]
AsyncSubjectLoader = Callable[[str], Awaitable["FlaskSubject | None"]]


# Flask configuration keys, and the attribute each sets.
_CONFIG_KEYS = {
    "NEOZEN_COOKIE_NAME": "cookie_name",
    "NEOZEN_COOKIE_MAX_AGE": "cookie_max_age",
    "NEOZEN_COOKIE_SECURE": "cookie_secure",
    "NEOZEN_COOKIE_HTTPONLY": "cookie_httponly",
    "NEOZEN_COOKIE_SAMESITE": "cookie_samesite",
    "NEOZEN_COOKIE_PATH": "cookie_path",
    "NEOZEN_COOKIE_DOMAIN": "cookie_domain",
    "NEOZEN_LOGIN_VIEW": "login_view",
    "NEOZEN_LOGIN_MESSAGE": "login_message",
    "NEOZEN_LOGIN_MESSAGE_CATEGORY": "login_message_category",
}


def _duration(value: timedelta | float | None) -> timedelta | None:
    """A timedelta, or seconds."""
    return timedelta(seconds=value) if isinstance(value, int | float) else value


@dataclass
class NeoZenState:
    """Internal state stored on Flask app."""

    extension: NeoZen
    session_service: SessionServiceProtocol | None = None


class NeoZen:
    """NeoZen Flask extension for authentication.

    Provides Flask-Login-style ergonomics while using NeoZen's
    session management and authentication factors under the hood.

    Example:
        app = Flask(__name__)
        neozen = NeoZen(app)

        @neozen.subject_loader
        def load_user(subject_id: str):
            return User.query.get(subject_id)

        @app.route("/dashboard")
        @login_required
        def dashboard():
            return render_template("dashboard.html")
    """

    def __init__(
        self,
        app: Flask | None = None,
        *,
        session_service: SessionServiceProtocol | None = None,
        role_service: SubjectRolesProtocol | None = None,
        policies: Sequence[Policy] = (),
        cookie_name: str = "neozen_session",
        cookie_max_age: timedelta | None = None,
        cookie_secure: bool = True,
        cookie_httponly: bool = True,
        cookie_samesite: str = "Lax",
        cookie_path: str = "/",
        cookie_domain: str | None = None,
        login_view: str | None = None,
        login_message: str = "Please log in to access this page.",
        login_message_category: str = "error",
    ) -> None:
        """Initialize the extension.

        Args:
            app: Flask application (can also use init_app later)
            session_service: NeoZen SessionService instance
            role_service: Where `roles_required`, `permissions_required`,
                `has_role` and `has_permission` find the signed-in
                subject's roles (a `RoleServiceFactory`). Without it, they
                read the user object's `roles` and `permissions`.
            policies: What `permissions_required` and `has_permission` ask
                besides the roles, as `AuthorizationService` does: a DENY
                wins over any role.
            cookie_name: Name of the session cookie
            cookie_max_age: How long a remembered sign-in's cookie lasts
                (default: the session's lifetime)
            cookie_secure: Set Secure flag on cookie
            cookie_httponly: Set HttpOnly flag on cookie
            cookie_samesite: SameSite cookie policy
            cookie_path: Cookie path
            cookie_domain: Cookie domain (None for the current host only)
            login_view: Endpoint name to redirect unauthenticated users
            login_message: Flash message for unauthenticated access
            login_message_category: Flash category for login message
        """
        self.session_service = session_service
        self.role_service = role_service
        self.policies = policies
        self.cookie_name = cookie_name
        self.cookie_max_age = cookie_max_age
        self.cookie_secure = cookie_secure
        self.cookie_httponly = cookie_httponly
        self.cookie_samesite = cookie_samesite
        self.cookie_path = cookie_path
        self.cookie_domain = cookie_domain
        self.login_view = login_view
        self.login_message = login_message
        self.login_message_category = login_message_category

        # Callbacks (stored on extension, not app state, so they can be set before init_app)
        self._subject_loader: SubjectLoader | None = None
        self._unauthorized_callback: Callable[[], ResponseReturnValue] | None = None

        if app is not None:
            self.init_app(app)

    def init_app(self, app: Flask) -> None:
        """Initialize with a Flask application (factory pattern).

        Args:
            app: Flask application instance
        """
        # Store state on app
        if not hasattr(app, "extensions"):
            app.extensions = {}

        state = NeoZenState(
            extension=self,
            session_service=self.session_service,
        )
        app.extensions["neozen"] = state

        # Load config from app.config
        self._load_config(app)

        # Register hooks
        app.before_request(self._load_user_from_request)
        app.after_request(self._handle_session_cookie)

    def _load_config(self, app: Flask) -> None:
        """Load configuration from Flask app.config: it overrides the
        constructor's arguments."""
        for key, attribute in _CONFIG_KEYS.items():
            if key in app.config:
                setattr(self, attribute, app.config[key])
        self.cookie_max_age = _duration(self.cookie_max_age)

    def _get_state(self) -> NeoZenState:
        """Get NeoZen state from current app."""
        from flask import current_app  # ruff: ignore[import-outside-top-level]

        if "neozen" not in current_app.extensions:
            msg = (
                "NeoZen extension not initialized. "
                "Did you forget to call neozen.init_app(app)?"
            )
            raise RuntimeError(msg)
        return current_app.extensions["neozen"]

    def subject_loader(
        self, callback: SubjectLoader | AsyncSubjectLoader
    ) -> SubjectLoader | AsyncSubjectLoader:
        """Register a subject loader function.

        The loader receives a subject_id and should return the Subject
        or None if not found. Can be sync or async.

        Can be called before or after init_app().

        Example:
            @neozen.subject_loader
            def load_user(subject_id: str) -> User | None:
                return User.query.get(subject_id)

            # Or async:
            @neozen.subject_loader
            async def load_user(subject_id: str) -> User | None:
                async with db.session() as session:
                    return await session.get(User, subject_id)
        """
        if inspect.iscoroutinefunction(callback):
            self._subject_loader = lambda subject_id: run_sync(callback(subject_id))
        else:
            self._subject_loader = typing.cast("SubjectLoader", callback)
        return callback

    def unauthorized_handler(
        self, callback: Callable[[], ResponseReturnValue]
    ) -> Callable[[], ResponseReturnValue]:
        """Register custom unauthorized handler.

        This handler is called when an unauthenticated user tries to
        access a protected route and no login_view is configured.

        Can be called before or after init_app().

        Example:
            @neozen.unauthorized_handler
            def handle_unauthorized():
                return jsonify({"error": "Unauthorized"}), 401
        """
        self._unauthorized_callback = callback
        return callback

    def _load_user_from_request(self) -> None:
        """Before request hook to load user from session cookie."""
        # Initialize request-scoped state
        g._neozen_user = None
        g._neozen_session = None
        g._neozen_user_loaded = False
        g._neozen_login_user = None  # Subject to log in after request
        g._neozen_logout = False  # Flag to logout after request

        state = self._get_state()
        token = request.cookies.get(self.cookie_name)

        if not token or not state.session_service:
            return

        # Validate session token
        try:
            session = run_sync(state.session_service.validate_session(token))
            g._neozen_session = session
        except SessionError:
            # Invalid or expired session
            pass

    def _load_subject(self) -> FlaskSubject | AnonymousUser:
        """Lazily load the subject from the session."""
        # An earlier before_request may have answered before NeoZen's ran.
        if "_neozen_user_loaded" not in g:
            return AnonymousUser()
        if g._neozen_user_loaded:
            return g._neozen_user or AnonymousUser()

        g._neozen_user_loaded = True

        if not g._neozen_session or not self._subject_loader:
            g._neozen_user = None
            return AnonymousUser()

        subject = self._subject_loader(g._neozen_session.subject_id)
        # Nobody, if the password changed since the sign-in.
        if subject is not None and not stamp_holds(g._neozen_session, subject):
            subject = None

        g._neozen_user = subject
        return subject if subject is not None else AnonymousUser()

    def _handle_session_cookie(self, response: Response) -> Response:
        """After request hook to set/clear session cookie.

        It also runs when an earlier ``before_request`` hook (a CSRF check,
        say) answered first and ours never set up ``g``.
        """
        login = g.get("_neozen_login_user")
        if login is not None:
            _subject, token, max_age = login
            response.set_cookie(
                self.cookie_name,
                token,
                max_age=max_age,
                secure=self.cookie_secure,
                httponly=self.cookie_httponly,
                samesite=self.cookie_samesite,
                path=self.cookie_path,
                domain=self.cookie_domain,
            )

        elif g.get("_neozen_logout"):
            # On the same path and domain, or the browser keeps the cookie.
            response.delete_cookie(
                self.cookie_name,
                path=self.cookie_path,
                domain=self.cookie_domain,
                secure=self.cookie_secure,
                httponly=self.cookie_httponly,
                samesite=self.cookie_samesite,
            )

        return response

    def handle_unauthorized(self) -> ResponseReturnValue:
        """Handle unauthorized access.

        Returns a response for unauthenticated users trying to access
        protected routes.
        """
        # Use custom handler if registered
        if self._unauthorized_callback:
            return self._unauthorized_callback()

        # Flash message and redirect to login view
        if self.login_view:
            if self.login_message:
                flash(self.login_message, self.login_message_category)
            return redirect(
                login_url_with_next(
                    url_for(self.login_view),
                    request.script_root + request.path,  # the mount too
                    request.query_string.decode(),
                )
            )

        # Default: return 401
        from flask import abort  # ruff: ignore[import-outside-top-level]

        abort(401)


def _get_neozen() -> NeoZen:
    """Get NeoZen extension from current app."""
    from flask import current_app  # ruff: ignore[import-outside-top-level]

    if "neozen" not in current_app.extensions:
        msg = "NeoZen extension not initialized."
        raise RuntimeError(msg)
    return current_app.extensions["neozen"].extension


__all__ = ["NeoZen", "NeoZenState", "SubjectRolesProtocol"]
