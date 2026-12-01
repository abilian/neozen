"""Unit tests for NeoZen Litestar extension."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import pytest
from litestar import Litestar, Request, Response, get, post
from litestar.testing import TestClient
from litestar.types.asgi_types import HeaderScope

from neozen.ext.litestar import (
    AuthenticationRequiredError,
    NeoZenConfig,
    NeoZenPlugin,
    fresh_login_required,
    get_current_user,
    is_authenticated,
    login_required,
    login_user,
    logout_user,
    permissions_required,
    roles_required,
)
from neozen.ext.litestar.middleware import session_token

# =============================================================================
# Test Fixtures
# =============================================================================


@dataclass
class DemoUser:
    """Simple demo user."""

    id: str
    email: str
    roles: tuple[str, ...] = ()
    permissions: tuple[str, ...] = ()


@dataclass
class InMemorySession:
    """Simple session object."""

    token: str
    subject_id: str
    created_at: datetime


@dataclass
class InMemorySessionService:
    """Simple in-memory session service for testing."""

    sessions: dict[str, dict] = field(default_factory=dict)

    async def create_session(
        self,
        subject_id: str,
        *,
        ip_address: str | None = None,
        user_agent: str | None = None,
        password_stamp: str | None = None,
    ) -> str:
        token = secrets.token_urlsafe(32)
        self.sessions[token] = {"subject_id": subject_id}
        return token

    async def validate_session(self, token: str) -> InMemorySession | None:
        data = self.sessions.get(token)
        if data:
            started = data.get("created_at", datetime.now(UTC))
            return InMemorySession(token, data["subject_id"], started)
        return None

    async def revoke_session_by_token(self, token: str) -> None:
        self.sessions.pop(token, None)


@pytest.fixture
def session_service():
    return InMemorySessionService()


@pytest.fixture
def users_db():
    return {
        "user_1": DemoUser("user_1", "test@example.com"),
        "admin_1": DemoUser(
            "admin_1",
            "admin@example.com",
            roles=("admin",),
            permissions=("user:delete",),
        ),
    }


@pytest.fixture
def config(session_service, users_db):
    async def load_subject(subject_id: str) -> DemoUser | None:  # noqa: RUF029
        return users_db.get(subject_id)

    return NeoZenConfig(
        session_service=session_service,
        subject_loader=load_subject,
        cookie_secure=False,
    )


# For an API: an anonymous client gets a 401, not a redirect.
@get(
    "/api/admin-only",
    guards=[roles_required("admin", redirect=False)],
    sync_to_thread=False,
)
def api_admin_only(request: Request) -> Response:
    return Response(content={"status": "ok"}, media_type="application/json")


@get(
    "/api/can-delete",
    guards=[permissions_required("user:delete", redirect=False)],
    sync_to_thread=False,
)
def api_can_delete(request: Request) -> Response:
    return Response(content={"status": "ok"}, media_type="application/json")


@pytest.fixture
def app(config):
    @get("/")
    async def index(request: Request) -> Response:
        user = await get_current_user(request)
        return Response(
            content={
                "authenticated": user is not None,
                "session": is_authenticated(request),
                "user_id": user.id if user else None,
            },
            media_type="application/json",
        )

    @get("/protected", guards=[login_required(redirect=False)])
    async def protected(request: Request) -> Response:
        user = await get_current_user(request)
        assert user is not None
        return Response(
            content={"user_id": user.id},
            media_type="application/json",
        )

    @get("/protected-redirect", guards=[login_required()], sync_to_thread=False)
    def protected_redirect(request: Request) -> Response:
        return Response(content={"status": "ok"}, media_type="application/json")

    @get("/admin-only", guards=[roles_required("admin")], sync_to_thread=False)
    def admin_only(request: Request) -> Response:
        return Response(content={"status": "ok"}, media_type="application/json")

    @get(
        "/can-delete",
        guards=[permissions_required("user:delete")],
        sync_to_thread=False,
    )
    def can_delete(request: Request) -> Response:
        return Response(content={"status": "ok"}, media_type="application/json")

    @get("/sensitive", guards=[fresh_login_required()], sync_to_thread=False)
    def sensitive(request: Request) -> Response:
        return Response(content={"status": "ok"}, media_type="application/json")

    @get("/login", sync_to_thread=False)
    def login_route(request: Request) -> Response:
        return Response(content={"page": "login"}, media_type="application/json")

    @post("/api/login")
    async def api_login(request: Request) -> dict[str, str]:
        """An API sign-in: the token goes in the body, no cookie."""
        user = await config.get_subject((await request.json())["user_id"])
        assert user is not None
        return {"token": await login_user(request, None, user)}

    @post("/api/logout")
    async def api_logout(request: Request) -> Response:
        response = Response(content={"status": "ok"}, media_type="application/json")
        await logout_user(request, response)
        return response

    return Litestar(
        route_handlers=[
            index,
            protected,
            protected_redirect,
            admin_only,
            can_delete,
            api_admin_only,
            api_can_delete,
            sensitive,
            login_route,
            api_login,
            api_logout,
        ],
        plugins=[NeoZenPlugin(config)],
    )


@pytest.fixture
def client(app):
    return TestClient(app)


# =============================================================================
# Tests
# =============================================================================


class TestNeoZenConfig:
    """Tests for NeoZenConfig."""

    @pytest.mark.anyio
    async def test_create_session(self, config, users_db):
        user = users_db["user_1"]
        token = await config.create_session(user.id)
        assert token is not None
        assert len(token) > 0

    @pytest.mark.anyio
    async def test_get_session(self, config, users_db):
        user = users_db["user_1"]
        token = await config.create_session(user.id)
        session = await config.get_session(token)
        assert session is not None
        assert session.subject_id == user.id

    @pytest.mark.anyio
    async def test_get_session_invalid(self, config):
        session = await config.get_session("invalid_token")
        assert session is None

    @pytest.mark.anyio
    async def test_get_subject(self, config):
        subject = await config.get_subject("user_1")
        assert isinstance(subject, DemoUser)
        assert subject.email == "test@example.com"

    @pytest.mark.anyio
    async def test_get_subject_not_found(self, config):
        subject = await config.get_subject("nonexistent")
        assert subject is None

    @pytest.mark.anyio
    async def test_revoke_session(self, config, users_db):
        user = users_db["user_1"]
        token = await config.create_session(user.id)
        await config.revoke_session(token)
        session = await config.get_session(token)
        assert session is None


class TestNeoZenMiddleware:
    """Tests for NeoZenMiddleware."""

    def test_unauthenticated_request(self, client):
        response = client.get("/")
        data = response.json()
        assert data["authenticated"] is False
        assert data["session"] is False
        assert data["user_id"] is None

    def test_authenticated_request(self, client, session_service, users_db):
        # Create a session directly in the service dict
        user = users_db["user_1"]
        token = secrets.token_urlsafe(32)
        session_service.sessions[token] = {"subject_id": user.id}

        # Set cookie on client and make request
        client.cookies.set("neozen_session", token)
        response = client.get("/")
        data = response.json()
        assert data["authenticated"] is True
        assert data["session"] is True
        assert data["user_id"] == "user_1"


class TestLoginRequired:
    """Tests for login_required guard."""

    def test_unauthenticated_returns_401(self, client):
        response = client.get("/protected")
        assert response.status_code == 401

    def test_unauthenticated_redirects(self, client):
        response = client.get("/protected-redirect", follow_redirects=False)
        assert response.status_code in (302, 303, 307)
        assert "/login" in response.headers.get("location", "")

    def test_app_handler_overrides_the_plugin(self, config):
        @get("/p", guards=[login_required()], sync_to_thread=False)
        def protected(request: Request) -> Response:
            return Response(content={})

        def teapot(request: Request, exc: AuthenticationRequiredError) -> Response:
            return Response(content={}, status_code=418)

        app = Litestar(
            route_handlers=[protected],
            plugins=[NeoZenPlugin(config)],
            exception_handlers={AuthenticationRequiredError: teapot},
        )
        assert TestClient(app).get("/p").status_code == 418

    def test_authenticated_access(self, client, session_service, users_db):
        user = users_db["user_1"]
        # Create session directly
        token = secrets.token_urlsafe(32)
        session_service.sessions[token] = {"subject_id": user.id}

        # Set cookie on client and make request
        client.cookies.set("neozen_session", token)
        response = client.get("/protected")
        assert response.status_code == 200
        data = response.json()
        assert data["user_id"] == "user_1"


class TestFreshLoginRequired:
    """A sensitive route wants a sign-in of the last 15 minutes."""

    def _signed_in(self, client, session_service, minutes_ago: int) -> None:
        token = secrets.token_urlsafe(32)
        started = datetime.now(UTC) - timedelta(minutes=minutes_ago)
        session_service.sessions[token] = {
            "subject_id": "user_1",
            "created_at": started,
        }
        client.cookies.set("neozen_session", token)

    def test_a_recent_sign_in_passes(self, client, session_service):
        self._signed_in(client, session_service, minutes_ago=10)

        assert client.get("/sensitive").status_code == 200

    def test_an_old_sign_in_signs_in_again_and_comes_back(
        self, client, session_service
    ):
        self._signed_in(client, session_service, minutes_ago=30)

        response = client.get("/sensitive", follow_redirects=False)

        assert response.status_code in (302, 303, 307)
        assert response.headers["location"] == "/login?next=%2Fsensitive"

    def test_anonymous_requests_sign_in(self, client):
        response = client.get("/sensitive", follow_redirects=False)

        assert response.status_code in (302, 303, 307)
        assert response.headers["location"] == "/login?next=%2Fsensitive"


class TestRoleAndPermissionGuards:
    """The guards must load the user themselves, before the handler runs."""

    def _login(self, client, session_service, subject_id: str) -> None:
        token = secrets.token_urlsafe(32)
        session_service.sessions[token] = {"subject_id": subject_id}
        client.cookies.set("neozen_session", token)

    @pytest.mark.parametrize("path", ["/admin-only", "/can-delete"])
    def test_unauthenticated_is_sent_to_sign_in(self, client, path):
        response = client.get(path, follow_redirects=False)

        assert response.status_code in (302, 303, 307)
        assert response.headers["location"] == f"/login?next=%2F{path[1:]}"

    @pytest.mark.parametrize("path", ["/admin-only", "/can-delete"])
    def test_authorized_user_passes(self, client, session_service, path):
        self._login(client, session_service, "admin_1")
        assert client.get(path).status_code == 200

    @pytest.mark.parametrize("path", ["/admin-only", "/can-delete"])
    def test_unauthorized_user_gets_403(self, client, session_service, path):
        self._login(client, session_service, "user_1")
        assert client.get(path).status_code == 403

    @pytest.mark.parametrize("path", ["/api/admin-only", "/api/can-delete"])
    def test_an_api_route_answers_401_to_anonymous(self, client, session_service, path):
        assert client.get(path, follow_redirects=False).status_code == 401
        self._login(client, session_service, "admin_1")
        assert client.get(path).status_code == 200


class TestHelpers:
    """Tests for helper functions."""

    def test_anonymous_has_no_user(self, client):
        response = client.get("/")
        data = response.json()
        assert data["authenticated"] is False
        assert data["session"] is False

    def test_a_session_gives_the_user(self, client, session_service, users_db):
        user = users_db["user_1"]
        # Create session directly
        token = secrets.token_urlsafe(32)
        session_service.sessions[token] = {"subject_id": user.id}

        # Set cookie on client and make request
        client.cookies.set("neozen_session", token)
        response = client.get("/")
        data = response.json()
        assert data["authenticated"] is True
        assert data["session"] is True


class TestBearerTokens:
    """API clients send their session token as ``Authorization: Bearer``."""

    def _sign_in(self, client: TestClient, user_id: str = "user_1") -> str:
        response = client.post("/api/login", json={"user_id": user_id})
        assert "set-cookie" not in response.headers
        return response.json()["token"]

    def test_token_authenticates(self, client):
        token = self._sign_in(client)
        response = client.get("/", headers={"Authorization": f"Bearer {token}"})
        assert response.json() == {
            "authenticated": True,
            "session": True,
            "user_id": "user_1",
        }

    @pytest.mark.parametrize("path", ["/protected", "/admin-only", "/can-delete"])
    def test_guards_accept_the_token(self, client, path):
        token = self._sign_in(client, "admin_1")
        response = client.get(path, headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200

    def test_unknown_token_is_anonymous(self, client):
        headers = {"Authorization": "Bearer not-a-session"}
        assert client.get("/protected", headers=headers).status_code == 401

    def test_cookie_wins_over_the_header(self, client):
        cookie = self._sign_in(client, "user_1")
        header = self._sign_in(client, "admin_1")
        client.cookies.set("neozen_session", cookie)
        response = client.get("/", headers={"Authorization": f"Bearer {header}"})
        assert response.json()["user_id"] == "user_1"

    def test_logout_revokes_the_token(self, client):
        headers = {"Authorization": f"Bearer {self._sign_in(client)}"}
        client.post("/api/logout", headers=headers)
        assert client.get("/protected", headers=headers).status_code == 401


def _scope(*headers: tuple[bytes, bytes]) -> HeaderScope:
    return {"headers": list(headers)}


class TestSessionToken:
    @pytest.mark.parametrize(
        "header", [b"Bearer abc", b"bearer abc", b"BEARER  abc ", b" Bearer abc"]
    )
    def test_bearer_scheme_is_case_insensitive(self, header):
        assert session_token(_scope((b"authorization", header)), "sid") == "abc"

    @pytest.mark.parametrize(
        "header", [b"Basic dXNlcjpwdw==", b"Bearer", b"Bearer   ", b"abc", b""]
    )
    def test_other_headers_give_no_token(self, header):
        assert session_token(_scope((b"authorization", header)), "sid") is None

    def test_cookie_among_others(self):
        scope = _scope((b"cookie", b"theme=dark; sid=abc; lang=fr"))
        assert session_token(scope, "sid") == "abc"

    def test_empty_cookie_falls_back_to_the_header(self):
        scope = _scope((b"cookie", b"sid="), (b"authorization", b"Bearer abc"))
        assert session_token(scope, "sid") == "abc"
