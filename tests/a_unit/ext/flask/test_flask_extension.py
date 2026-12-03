"""Unit tests for NeoZen Flask extension."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from flask import Flask, g, jsonify, request, session as flask_session

from neozen.core.authz.models import Role
from neozen.core.authz.policy import PolicyResult
from neozen.core.security.rate_limit import RateLimitConfig, RateLimiter
from neozen.core.security.rate_limit_store import InMemoryRateLimitStore
from neozen.core.session.service import SessionNotFoundError, SessionService
from neozen.ext.flask import (
    AnonymousUser,
    NeoZen,
    UserMixin,
    confirm_login,
    current_user,
    fresh_login_required,
    has_permission,
    has_role,
    login_required,
    login_user,
    logout_other_sessions,
    logout_user,
    permissions_required,
    roles_required,
    user_logged_in,
    user_logged_out,
)
from neozen.ext.flask.rate_limit import rate_limit, report_login
from neozen.web.auth.responses import unauthorized_body
from tests.conftest import MockStorage


class TestAnonymousUser:
    """Tests for AnonymousUser class."""

    def test_is_authenticated_false(self):
        user = AnonymousUser()
        assert user.is_authenticated is False

    def test_is_anonymous_true(self):
        user = AnonymousUser()
        assert user.is_anonymous is True

    def test_is_active_false(self):
        user = AnonymousUser()
        assert user.is_active is False

    def test_id_is_none(self):
        user = AnonymousUser()
        assert user.id is None

    def test_bool_false(self):
        user = AnonymousUser()
        assert bool(user) is False

    def test_repr(self):
        user = AnonymousUser()
        assert repr(user) == "<AnonymousUser>"


class TestUserMixin:
    """Tests for UserMixin class."""

    def test_is_authenticated_true(self):
        class User(UserMixin):
            pass

        user = User()
        assert user.is_authenticated is True

    def test_is_anonymous_false(self):
        class User(UserMixin):
            pass

        user = User()
        assert user.is_anonymous is False

    def test_bool_true(self):
        class User(UserMixin):
            pass

        user = User()
        assert bool(user) is True


class TestNeoZenExtension:
    """Tests for NeoZen extension initialization."""

    def test_init_with_app(self):
        app = Flask(__name__)
        app.secret_key = "test-secret"
        neozen = NeoZen(app)

        assert "neozen" in app.extensions
        assert app.extensions["neozen"].extension is neozen

    def test_earlier_hook_answering_first_is_not_an_error(self):
        """A CSRF check registered before NeoZen may refuse the request."""
        app = Flask(__name__)
        app.secret_key = "test-secret"
        app.before_request(lambda: ("refused", 400))
        NeoZen(app)

        response = app.test_client().post("/")

        assert response.status_code == 400

    def test_init_app_factory_pattern(self):
        app = Flask(__name__)
        app.secret_key = "test-secret"
        neozen = NeoZen()
        neozen.init_app(app)

        assert "neozen" in app.extensions

    def test_config_from_app(self):
        app = Flask(__name__)
        app.secret_key = "test-secret"
        app.config["NEOZEN_COOKIE_NAME"] = "my_session"
        app.config["NEOZEN_LOGIN_VIEW"] = "auth.login"

        neozen = NeoZen(app)

        assert neozen.cookie_name == "my_session"
        assert neozen.login_view == "auth.login"

    def test_subject_loader_decorator(self):
        app = _app()
        neozen = NeoZen(app, session_service=_OneSession())

        @neozen.subject_loader
        def load_user(user_id: str):
            return _User(user_id)

        assert _current_user_id(app, neozen) == "123"

    def test_subject_loader_before_init(self):
        """subject_loader can be called before init_app."""
        neozen = NeoZen(session_service=_OneSession())

        @neozen.subject_loader
        def load_user(user_id: str):
            return _User(user_id)

        app = _app()
        neozen.init_app(app)

        assert _current_user_id(app, neozen) == "123"

    def test_unauthorized_handler_decorator(self):
        app = Flask(__name__)
        app.secret_key = "test-secret"
        neozen = NeoZen(app)

        @neozen.unauthorized_handler
        def handle_unauth():
            return jsonify({"error": "Go away"}), 418

        @app.route("/protected")
        @login_required
        def protected():
            return "secret"

        response = app.test_client().get("/protected")

        assert response.status_code == 418


@dataclasses.dataclass(frozen=True)
class _User:
    id: str
    is_authenticated: bool = True


@dataclasses.dataclass(frozen=True)
class _Session:
    """What the extension reads of a session."""

    subject_id: str
    created_at: datetime


class _OneSession(SessionService[Any]):
    """A session service that knows one token, for subject "123"."""

    def __init__(self, created_at: datetime | None = None) -> None:
        super().__init__(MockStorage(_Session), "key", lifetime=timedelta(days=30))
        self.created_at = created_at or datetime.now(UTC)

    async def validate_session(
        self, token: str, *, update_activity: bool = True
    ) -> Any:
        if token != "the-token":
            raise SessionNotFoundError
        return _Session("123", self.created_at)


class _Sessions(SessionService[Any]):
    """Sessions in memory, for subject "123", each started when created."""

    def __init__(self) -> None:
        super().__init__(MockStorage(_Session), "key")
        self.started: dict[str, datetime] = {}
        self.issued = 0  # not len(started): a revoked token's name comes back

    async def create_session(self, subject_id: str, **_: Any) -> str:
        self.issued += 1
        token = f"token-{self.issued}"
        self.started[token] = datetime.now(UTC)
        return token

    async def validate_session(
        self, token: str, *, update_activity: bool = True
    ) -> Any:
        if token not in self.started:
            raise SessionNotFoundError
        return _Session("123", self.started[token])

    async def revoke_session_by_token(self, token: str) -> None:
        self.started.pop(token, None)


def _app() -> Flask:
    app = Flask(__name__)
    app.secret_key = "test-secret"
    return app


def _current_user_id(app: Flask, neozen: NeoZen) -> str:
    @app.route("/me")
    def me() -> str:
        return str(current_user.id)

    client = app.test_client()
    client.set_cookie(neozen.cookie_name, "the-token")
    return client.get("/me").text


class TestLoginRequired:
    """Tests for login_required decorator."""

    def test_unauthenticated_redirects(self):
        app = Flask(__name__)
        app.secret_key = "test-secret"
        _neozen = NeoZen(app, login_view="login")  # noqa: F841 - needed for side effects

        @app.route("/login")
        def login():
            return "login page"

        @app.route("/protected")
        @login_required
        def protected():
            return "protected content"

        with app.test_client() as client:
            response = client.get("/protected")
            assert response.status_code == 302
            assert "/login" in response.headers["Location"]

    def test_unauthenticated_returns_401_for_api(self):
        app = Flask(__name__)
        app.secret_key = "test-secret"
        _neozen = NeoZen(app)  # noqa: F841 - needed for side effects

        @app.route("/api/protected")
        @login_required(redirect=False)
        def api_protected():
            return jsonify({"data": "secret"})

        with app.test_client() as client:
            response = client.get("/api/protected")
            assert response.status_code == 401
            data = response.get_json()
            assert data == unauthorized_body()


class TestCurrentUserProxy:
    """Tests for current_user proxy."""

    def test_outside_request_context_returns_anonymous(self):
        assert isinstance(current_user, AnonymousUser)

    def test_in_request_context_without_session(self):
        app = Flask(__name__)
        app.secret_key = "test-secret"
        _neozen = NeoZen(app)  # noqa: F841 - needed for side effects

        @app.route("/test")
        def test_route():
            return jsonify({"is_authenticated": current_user.is_authenticated})

        with app.test_client() as client:
            assert client.get("/test").get_json() == {"is_authenticated": False}


@dataclasses.dataclass(frozen=True)
class _HostUser:
    """A host model: no `roles`, no `permissions`."""

    id: str
    is_authenticated: bool = True


class _CountingRoles:
    """A role service holding the roles of subject "123", counting queries."""

    def __init__(self, *roles: Role) -> None:
        self.roles = list(roles)
        self.queries = 0

    async def get_roles(self, subject_id: str) -> list[Role]:
        self.queries += 1
        return self.roles if subject_id == "123" else []


_EDITOR = Role(id="r1", name="editor", permissions=frozenset({"article:*"}))


class TestRoleChecksThroughRoleService:
    def _client(self, roles: _CountingRoles, policies: tuple[Any, ...] = ()):
        app = _app()
        neozen = NeoZen(
            app, session_service=_OneSession(), role_service=roles, policies=policies
        )

        @neozen.subject_loader
        def load_user(user_id: str):
            return _HostUser(f"host-{user_id}")

        @app.route("/edit")
        @roles_required("admin", "editor")
        @permissions_required("article:edit", "article:publish")
        def edit():
            return f"{has_role('editor')} {has_role('admin')}"

        @app.route("/admin")
        @roles_required("admin")
        def admin():
            return "ok"

        @app.route("/may-publish")
        def may_publish():
            return str(has_permission("article:publish"))

        client = app.test_client()
        client.set_cookie(neozen.cookie_name, "the-token")
        return client

    def test_roles_come_from_neozen_once_per_request(self):
        roles = _CountingRoles(_EDITOR)
        client = self._client(roles)

        response = client.get("/edit")

        assert response.text == "True False"
        assert roles.queries == 1
        assert client.get("/admin").status_code == 403
        assert roles.queries == 2

    def test_a_subject_without_the_role_or_permission_is_refused(self):
        reader = Role(id="r2", name="editor", permissions=frozenset({"article:read"}))
        client = self._client(_CountingRoles(reader))

        assert client.get("/edit").status_code == 403

    def test_anonymous_is_sent_to_sign_in_without_a_query(self):
        roles = _CountingRoles(_EDITOR)
        client = self._client(roles)
        client.delete_cookie("neozen_session")

        assert client.get("/admin").status_code == 401
        assert roles.queries == 0

    def test_a_policy_that_denies_wins_over_the_roles(self):
        """As in `AuthorizationService`, asked about the session's subject."""
        asked: list[Any] = []

        class Blocked:
            def evaluate(self, subject_id: Any, *_: Any) -> PolicyResult:
                asked.append(subject_id)
                return PolicyResult.DENY

        client = self._client(_CountingRoles(_EDITOR), (Blocked(),))

        assert client.get("/edit").status_code == 403
        assert client.get("/may-publish").text == "False"
        assert set(asked) == {"123"}

    def test_has_role_needs_a_role_service(self):
        app = _app()
        NeoZen(app, session_service=_OneSession())

        with app.test_request_context(), pytest.raises(RuntimeError):
            has_role("admin")


@dataclasses.dataclass(frozen=True)
class _PolicyUser:
    """A host model answering role questions itself, with no `roles` list."""

    id: str
    is_authenticated: bool = True

    def has_role(self, name: str) -> bool:
        return name == "editor"


def test_without_a_role_service_the_users_has_role_answers():
    app = _app()
    neozen = NeoZen(app, session_service=_OneSession())

    @neozen.subject_loader
    def load_user(user_id: str):
        return _PolicyUser(user_id)

    @app.route("/edit")
    @roles_required("editor")
    def edit():
        return "ok"

    client = app.test_client()
    client.set_cookie(neozen.cookie_name, "the-token")
    assert client.get("/edit").status_code == 200


class TestAsyncViewsAndFreshness:
    def test_decorators_wrap_async_views(self):
        app = _app()
        neozen = NeoZen(app, session_service=_OneSession())

        @neozen.subject_loader
        def load_user(user_id: str):
            return _User(user_id)

        @app.route("/async")
        @login_required(redirect=False)
        async def async_view() -> str:
            return str(current_user.id)

        client = app.test_client()
        assert client.get("/async").status_code == 401
        client.set_cookie(neozen.cookie_name, "the-token")
        assert client.get("/async").text == "123"

    @pytest.mark.parametrize(("age", "status"), [(1, 200), (60, 401)])
    def test_fresh_login_depends_on_the_session_age(self, age: int, status: int):
        app = _app()
        started = datetime.now(UTC) - timedelta(minutes=age)
        neozen = NeoZen(app, session_service=_OneSession(created_at=started))

        @neozen.subject_loader
        def load_user(user_id: str):
            return _User(user_id)

        @app.route("/sensitive")
        @fresh_login_required(redirect=False)
        def sensitive():
            return "ok"

        client = app.test_client()
        client.set_cookie(neozen.cookie_name, "the-token")
        assert client.get("/sensitive").status_code == status

    def test_confirm_login_makes_the_session_fresh(self):
        """It did nothing, so `fresh_login_required` asked again for ever."""
        sessions = _Sessions()
        sessions.started["old"] = datetime.now(UTC) - timedelta(hours=1)
        app = _app()
        neozen = NeoZen(app, session_service=sessions)

        @neozen.subject_loader
        def load_user(user_id: str):
            return _User(user_id)

        @app.route("/sensitive")
        @fresh_login_required(redirect=False)
        def sensitive():
            return "ok"

        @app.route("/confirm", methods=["POST"])
        @login_required(redirect=False)
        def confirm():
            confirm_login()  # once the password was given again
            return "confirmed"

        client = app.test_client()
        client.set_cookie(neozen.cookie_name, "old")
        assert client.get("/sensitive").status_code == 401

        assert client.post("/confirm").text == "confirmed"

        assert client.get("/sensitive").status_code == 200
        assert "old" not in sessions.started  # the stale session is over


class TestRateLimitDecorator:
    def _app(self, view: Any) -> Flask:
        limiter = RateLimiter(RateLimitConfig(max_attempts=2), InMemoryRateLimitStore())
        app = Flask(__name__)
        app.add_url_rule("/x", view_func=rate_limit(limiter)(view))
        return app

    def test_async_views_are_supported(self) -> None:
        async def view() -> dict:
            return {"ok": True}

        response = self._app(view).test_client().get("/x")
        assert response.status_code == 200
        assert "X-RateLimit-Limit" in response.headers

    def test_a_view_returning_a_dict_keeps_the_headers(self) -> None:
        def view() -> dict:
            return {"ok": True}

        response = self._app(view).test_client().get("/x")
        assert "X-RateLimit-Limit" in response.headers

    def test_over_the_limit_is_refused(self) -> None:
        def view() -> dict:
            return {"ok": True}

        client = self._app(view).test_client()
        statuses = [client.get("/x").status_code for _ in range(4)]
        assert statuses[0] == 200
        assert statuses[-1] == 429

    def test_a_reported_success_does_not_count(self) -> None:
        def view() -> dict:
            report_login(success=True)
            return {"ok": True}

        client = self._app(view).test_client()
        statuses = [client.get("/x").status_code for _ in range(4)]
        assert statuses == [200] * 4

    def test_each_account_has_its_own_count(self) -> None:
        limiter = RateLimiter(
            RateLimitConfig(max_attempts=2, by_ip=False), InMemoryRateLimitStore()
        )
        app = Flask(__name__)

        @app.post("/login")
        @rate_limit(limiter, get_subject_id=lambda: request.form["email"])
        def login() -> dict:
            return {"ok": False}

        client = app.test_client()
        tries = [client.post("/login", data={"email": "a"}) for _ in range(3)]
        assert [r.status_code for r in tries] == [200, 200, 429]
        assert client.post("/login", data={"email": "b"}).status_code == 200


def test_a_failing_subject_loader_is_not_signed_out() -> None:
    """A database outage must not look like nobody being signed in."""
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "s"
    extension = NeoZen(app)

    def loader(_: str) -> Any:
        msg = "database down"
        raise RuntimeError(msg)

    extension.subject_loader(loader)
    with app.test_request_context("/"):
        g._neozen_user_loaded = False
        g._neozen_user = None
        g._neozen_session = SimpleNamespace(subject_id="u1")
        with pytest.raises(RuntimeError, match="database down"):
            _ = current_user.id


def test_current_user_outside_a_request_is_anonymous() -> None:
    assert not current_user


class _SessionsToCreate(_OneSession):
    async def create_session(self, subject_id: Any, **_: Any) -> str:
        return "the-token"

    async def revoke_session_by_token(self, token: str) -> None:
        pass


def test_sign_in_and_out_signals_run_in_the_request() -> None:
    app = _app()
    neozen = NeoZen(app, session_service=_SessionsToCreate())

    @neozen.subject_loader
    def load_user(user_id: str):
        return _User(user_id)

    seen: list[tuple[str, str | None]] = []

    def on_login(sender: Flask, *, user: _User, ip_address: str | None, **_: Any):
        assert sender is app
        seen.append(("in", user.id))
        flask_session["cart"] = None  # what aipress24 does: per-user keys

    def on_logout(sender: Flask, *, user: _User, **_: Any):
        seen.append(("out", user.id))
        flask_session.pop("cart", None)

    @app.route("/login")
    def login():
        flask_session["cart"] = "someone else's"
        login_user(_User("123"))
        return ""

    @app.route("/logout")
    def logout():
        logout_user()
        return "kept" if "cart" in flask_session else "cleared"

    with user_logged_in.connected_to(on_login), user_logged_out.connected_to(on_logout):
        client = app.test_client()
        client.get("/login")
        with client.session_transaction() as stored:
            assert stored["cart"] is None
        assert client.get("/logout").text == "cleared"

    assert seen == [("in", "123"), ("out", "123")]


@pytest.mark.parametrize(
    ("config", "remember", "max_age"),
    [
        ({}, True, "Max-Age=2592000"),  # the session's lifetime
        ({}, False, None),  # ends with the browser
        ({"NEOZEN_COOKIE_MAX_AGE": 3600}, True, "Max-Age=3600"),
        ({"NEOZEN_COOKIE_MAX_AGE": timedelta(hours=2)}, True, "Max-Age=7200"),
    ],
)
def test_a_remembered_cookie_lasts_as_long_as_the_session(
    config: dict[str, Any], remember: bool, max_age: str | None
) -> None:
    app = _app()
    app.config.update(config)
    NeoZen(app, session_service=_SessionsToCreate())

    @app.route("/login")
    def login():
        login_user(_User("123"), remember=remember)
        return ""

    cookie = app.test_client().get("/login").headers["Set-Cookie"]
    if max_age is None:
        assert "Max-Age" not in cookie
    else:
        assert max_age in cookie


def test_the_cookie_is_set_and_cleared_on_its_path_and_domain() -> None:
    app = _app()
    app.config.update(NEOZEN_COOKIE_PATH="/app", NEOZEN_COOKIE_DOMAIN="example.com")
    neozen = NeoZen(app, session_service=_SessionsToCreate())
    neozen.subject_loader(_User)

    @app.route("/app/login")
    def login():
        login_user(_User("123"))
        return ""

    @app.route("/app/logout")
    def logout():
        logout_user()
        return ""

    client = app.test_client()
    set_cookie = client.get("/app/login").headers["Set-Cookie"]
    # The browser would send it to example.com; the test client is on localhost.
    client.set_cookie("neozen_session", "the-token", path="/app")
    cleared = client.get("/app/logout").headers["Set-Cookie"]

    for cookie in (set_cookie, cleared):
        assert "Path=/app" in cookie
        assert "Domain=example.com" in cookie
    assert "Max-Age=0" in cleared


def test_logout_other_sessions_needs_a_signed_in_user() -> None:
    """It used to fail with an AttributeError."""
    app = _app()
    NeoZen(app, session_service=_Sessions())
    with app.test_request_context(), pytest.raises(RuntimeError, match="signed-in"):
        logout_other_sessions(_User("1"))


@pytest.mark.parametrize("decorator", [roles_required, permissions_required])
def test_an_api_route_answers_401_to_an_anonymous_visitor(decorator: Any) -> None:
    app = _app()
    NeoZen(app, session_service=_Sessions())

    @app.route("/api")
    @decorator("admin:all", redirect=False)
    def api():
        return "ok"

    assert app.test_client().get("/api").status_code == 401


def test_signing_in_again_ends_the_session_it_replaces() -> None:
    """The old token stayed valid until it expired."""
    app = _app()
    sessions = _Sessions()
    NeoZen(app, session_service=sessions)

    @app.route("/login")
    def login():
        login_user(_User("123"))
        return ""

    client = app.test_client()
    client.get("/login")
    first = client.get_cookie("neozen_session")
    client.get("/login")
    second = client.get_cookie("neozen_session")

    assert first is not None
    assert second is not None
    assert first.value not in sessions.started
    assert second.value in sessions.started
