"""NeoZen Flask Extension.

Provides Flask-Login-style authentication using NeoZen's session management
and authentication factors.

Quick Start:
    from flask import Flask
    from neozen.ext.flask import NeoZen, login_required, current_user, login_user, logout_user

    app = Flask(__name__)
    app.secret_key = "your-secret-key"

    neozen = NeoZen(app, session_service=session_service)

    @neozen.subject_loader
    def load_user(subject_id: str):
        return User.query.get(subject_id)

    @app.route("/dashboard")
    @login_required
    def dashboard():
        return f"Hello, {current_user.email}!"

    @app.route("/login", methods=["POST"])
    def login():
        user = authenticate(...)
        login_user(user)
        return redirect("/dashboard")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        logout_user()
        return redirect("/")

Configuration:
    The following Flask config keys are supported:

    - NEOZEN_COOKIE_NAME: Session cookie name (default: "neozen_session")
    - NEOZEN_COOKIE_MAX_AGE: How long a remembered sign-in's cookie lasts, a
      timedelta or seconds (default: the session's lifetime)
    - NEOZEN_COOKIE_SECURE: Set Secure flag (default: True)
    - NEOZEN_COOKIE_HTTPONLY: Set HttpOnly flag (default: True)
    - NEOZEN_COOKIE_SAMESITE: SameSite policy (default: "Lax")
    - NEOZEN_COOKIE_PATH: Cookie path (default: "/")
    - NEOZEN_COOKIE_DOMAIN: Cookie domain (default: None, the current host)
    - NEOZEN_LOGIN_VIEW: Endpoint for login redirect (default: None)
    - NEOZEN_LOGIN_MESSAGE: Flash message for unauthorized access
    - NEOZEN_LOGIN_MESSAGE_CATEGORY: Flash category (default: "error")
"""

from __future__ import annotations

from neozen.core.sync import run_sync

from .decorators import (
    fresh_login_required,
    login_required,
    permissions_required,
    roles_required,
)
from .extension import NeoZen, NeoZenState, SubjectRolesProtocol
from .helpers import (
    confirm_login,
    current_user,
    has_permission,
    has_role,
    is_authenticated,
    login_user,
    logout_other_sessions,
    logout_user,
)
from .mixins import AnonymousUser, UserMixin
from .oauth import create_oauth_blueprint
from .rate_limit import (
    FlaskRateLimitMiddleware,
    get_client_ip,
    rate_limit,
    report_login,
)
from .signals import user_logged_in, user_logged_out

__all__ = [
    # Extension
    "NeoZen",
    "NeoZenState",
    "SubjectRolesProtocol",
    "run_sync",
    # Decorators
    "fresh_login_required",
    "login_required",
    "permissions_required",
    "roles_required",
    # Helpers
    "confirm_login",
    "current_user",
    "has_permission",
    "has_role",
    "is_authenticated",
    "login_user",
    "logout_other_sessions",
    "logout_user",
    # Mixins
    "AnonymousUser",
    "UserMixin",
    # OAuth
    "create_oauth_blueprint",
    # Rate limiting
    "FlaskRateLimitMiddleware",
    "get_client_ip",
    "rate_limit",
    "report_login",
    # Signals
    "user_logged_in",
    "user_logged_out",
]
