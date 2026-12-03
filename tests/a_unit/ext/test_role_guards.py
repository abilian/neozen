"""Role and permission guards, through each framework's own stack."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from litestar import Litestar, Router, get
from litestar.testing import TestClient as LitestarClient
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.testclient import TestClient as StarletteClient

from neozen.core.authz.models import Role
from neozen.core.authz.policy import PolicyResult
from neozen.core.authz.testing import ungranted
from neozen.core.security.rate_limit import RateLimitConfig, RateLimiter
from neozen.core.security.rate_limit_store import InMemoryRateLimitStore
from neozen.core.session import SessionNotFoundError, SessionService
from neozen.ext.litestar import NeoZenConfig, NeoZenPlugin
from neozen.ext.litestar.guards import (
    PermissionsRequiredGuard,
    RolesRequiredGuard,
    permissions_asked,
)
from neozen.ext.starlette import (
    NeoZenBackend,
    NeoZenMiddleware,
    login_required,
    permissions_required,
    roles_required,
)
from neozen.ext.starlette.rate_limit import LoginRateLimitMiddleware, report_login
from tests.conftest import MockStorage

COOKIE = {"neozen_session": "good"}
FRAMEWORKS = ["starlette", "litestar"]
# The NeoZen subject signed in; the app's own user has another id.
SUBJECT_ID = "s1"


class StubSessions(SessionService[Any]):
    """Knows the token "good", of subject `SUBJECT_ID`, signed in at `started`."""

    def __init__(self, started: datetime | None = None) -> None:
        super().__init__(MockStorage(object), "key")
        self.started = started or datetime.now(UTC)

    async def validate_session(
        self, token: str, *, update_activity: bool = True
    ) -> Any:
        if token != "good":
            raise SessionNotFoundError
        return SimpleNamespace(subject_id=SUBJECT_ID, created_at=self.started)


@dataclass
class HostUser:
    id: str = "u1"
    roles: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)


@dataclass
class PolicyUser:
    """A host user answering role questions itself, with no `roles` list."""

    id: str = "u1"

    def has_role(self, name: str) -> bool:
        return name == "editor"


@dataclass
class StubRoles:
    """The roles of subject `SUBJECT_ID`; nobody else holds any."""

    held: list[Role]

    async def get_roles(self, subject_id: str) -> list[Role]:
        return self.held if subject_id == SUBJECT_ID else []


def _role(name: str, *permissions: str) -> Role:
    return Role(id=name, name=name, permissions=frozenset(permissions))


def _starlette(
    user: HostUser | None, role_service: Any, policies: tuple[Any, ...] = ()
) -> StarletteClient:
    async def load(_: str) -> HostUser | None:
        return user

    backend = NeoZenBackend(
        session_service=StubSessions(),
        subject_loader=load,
        cookie_secure=False,
        role_service=role_service,
        policies=policies,
    )

    async def ok(request: Request) -> Response:
        return JSONResponse({})

    routes = [
        Route("/login-only", login_required(ok)),
        Route("/role", roles_required("editor", redirect_url="/login")(ok)),
        Route(
            "/permission",
            permissions_required("post:read", redirect_url="/login")(ok),
        ),
    ]
    app = Starlette(
        routes=routes, middleware=[Middleware(NeoZenMiddleware, backend=backend)]
    )
    return StarletteClient(app)


def _litestar(
    user: HostUser | None, role_service: Any, policies: tuple[Any, ...] = ()
) -> LitestarClient:
    async def load(_: str) -> HostUser | None:
        return user

    config = NeoZenConfig(
        session_service=StubSessions(),
        subject_loader=load,
        cookie_secure=False,
        role_service=role_service,
        policies=policies,
    )

    @get("/role", guards=[RolesRequiredGuard("editor")])
    async def role() -> dict:
        return {}

    @get("/permission", guards=[PermissionsRequiredGuard("post:read")])
    async def permission() -> dict:
        return {}

    app = Litestar(route_handlers=[role, permission], plugins=[NeoZenPlugin(config)])
    return LitestarClient(app)


def _get(
    framework: str, path: str, user: Any, roles: Any = None, policies: Any = ()
) -> Any:
    make = _starlette if framework == "starlette" else _litestar
    with make(user, roles, policies) as client:
        client.cookies.update(COOKIE)
        return client.get(path, follow_redirects=False)


def _status(
    framework: str, path: str, user: Any, roles: Any = None, policies: Any = ()
) -> int:
    return _get(framework, path, user, roles, policies).status_code


@pytest.mark.parametrize("framework", FRAMEWORKS)
@pytest.mark.parametrize("path", ["/role", "/permission"])
class TestWithoutARoleService:
    def test_nobody_signed_in_is_sent_to_sign_in(
        self, framework: str, path: str
    ) -> None:
        response = _get(framework, path, None)

        assert response.status_code in {302, 303}
        assert response.headers["location"] == f"/login?next=%2F{path[1:]}"

    def test_user_without_the_grant_is_forbidden(
        self, framework: str, path: str
    ) -> None:
        assert _status(framework, path, HostUser()) == 403

    def test_user_with_the_grant_gets_in(self, framework: str, path: str) -> None:
        user = HostUser(roles=["editor"], permissions=["post:read"])
        assert _status(framework, path, user) == 200


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_a_users_own_has_role_is_asked(framework: str) -> None:
    assert _status(framework, "/role", PolicyUser()) == 200


@pytest.mark.parametrize("framework", FRAMEWORKS)
class TestWithARoleService:
    def test_roles_from_the_service_count(self, framework: str) -> None:
        roles = StubRoles([_role("editor", "post:*")])
        assert _status(framework, "/role", HostUser(), roles) == 200
        assert _status(framework, "/permission", HostUser(), roles) == 200

    def test_the_users_own_attributes_do_not(self, framework: str) -> None:
        user = HostUser(roles=["editor"], permissions=["post:read"])
        roles = StubRoles([_role("viewer", "post:list")])
        assert _status(framework, "/role", user, roles) == 403
        assert _status(framework, "/permission", user, roles) == 403


@dataclass
class Answer:
    """A policy answering `result` about `SUBJECT_ID`, abstaining otherwise,
    and noting whom it was asked about."""

    result: PolicyResult
    asked: list[Any] = field(default_factory=list)

    def evaluate(
        self,
        subject_id: Any,
        action: str,
        resource: Any = None,
        context: Any = None,
    ) -> PolicyResult:
        self.asked.append(subject_id)
        return self.result if subject_id == SUBJECT_ID else PolicyResult.ABSTAIN


@pytest.mark.parametrize("framework", FRAMEWORKS)
class TestPolicies:
    """The guards decide as `has_permission` does: a DENY wins over a role."""

    def test_a_deny_wins_over_a_role(self, framework: str) -> None:
        roles = StubRoles([_role("editor", "post:*")])
        deny = Answer(PolicyResult.DENY)

        assert _status(framework, "/permission", HostUser(), roles, (deny,)) == 403
        assert deny.asked == [SUBJECT_ID]

    def test_a_deny_wins_without_a_role_service(self, framework: str) -> None:
        user = HostUser(permissions=["post:read"])
        deny = (Answer(PolicyResult.DENY),)
        assert _status(framework, "/permission", user, None, deny) == 403

    def test_an_allow_needs_no_role(self, framework: str) -> None:
        allow = (Answer(PolicyResult.ALLOW),)
        assert _status(framework, "/permission", HostUser(), StubRoles([]), allow) == (
            200
        )


def test_login_required_needs_a_live_subject() -> None:
    assert _status("starlette", "/login-only", HostUser()) == 200
    assert _status("starlette", "/login-only", None) == 401


class TestLoginRateLimitMiddleware:
    def _client(self, *, report: bool | None) -> StarletteClient:
        async def login(request: Request) -> Response:
            if report is not None:
                report_login(request, success=report)
            return JSONResponse({"page": "form"})

        limiter = RateLimiter(RateLimitConfig(max_attempts=3), InMemoryRateLimitStore())
        app = Starlette(
            routes=[Route("/login", login, methods=["POST"])],
            middleware=[Middleware(LoginRateLimitMiddleware, limiter=limiter)],
        )
        return StarletteClient(app)

    @pytest.mark.parametrize("report", [False, None])
    def test_a_200_is_not_a_success(self, report: bool | None) -> None:
        with self._client(report=report) as client:
            statuses = [client.post("/login").status_code for _ in range(5)]
        assert statuses[0] == 200
        assert statuses[-1] == 429

    def test_a_reported_success_counts_for_nothing_against_the_user(self) -> None:
        with self._client(report=True) as client:
            statuses = [client.post("/login").status_code for _ in range(5)]
        assert statuses == [200] * 5

    def test_a_failing_handler_still_counts(self) -> None:
        """A request that makes the handler fail mustn't be a free guess."""

        async def login(request: Request) -> Response:
            raise RuntimeError

        limiter = RateLimiter(RateLimitConfig(max_attempts=3), InMemoryRateLimitStore())
        app = Starlette(
            routes=[Route("/login", login, methods=["POST"])],
            middleware=[Middleware(LoginRateLimitMiddleware, limiter=limiter)],
        )
        with StarletteClient(app, raise_server_exceptions=False) as client:
            statuses = [client.post("/login").status_code for _ in range(5)]
        assert statuses[0] == 500
        assert statuses[-1] == 429


def test_the_login_middleware_needs_the_ip_dimension() -> None:
    config = RateLimitConfig(by_ip=False)
    limiter = RateLimiter(config, InMemoryRateLimitStore())
    app = Starlette(middleware=[Middleware(LoginRateLimitMiddleware, limiter=limiter)])

    with pytest.raises(ValueError, match="by_ip"), StarletteClient(app):
        pass


@pytest.mark.parametrize(("minutes_ago", "status"), [(1, 200), (60, 303)])
def test_starlette_fresh_login_depends_on_the_session_age(
    minutes_ago: int, status: int
) -> None:
    from neozen.ext.starlette import fresh_login_required  # noqa: PLC0415

    started = datetime.now(UTC) - timedelta(minutes=minutes_ago)

    async def load(_: str) -> HostUser:
        return HostUser()

    async def ok(request: Request) -> Response:
        return JSONResponse({})

    backend = NeoZenBackend(
        session_service=StubSessions(started),
        subject_loader=load,
        cookie_secure=False,
    )
    app = Starlette(
        routes=[Route("/sensitive", fresh_login_required(redirect_url="/login")(ok))],
        middleware=[Middleware(NeoZenMiddleware, backend=backend)],
    )
    with StarletteClient(app) as client:
        client.cookies.update(COOKIE)
        response = client.get("/sensitive", follow_redirects=False)
    assert response.status_code == status
    if status == 303:
        assert response.headers["location"] == "/login?next=%2Fsensitive"


def test_permissions_asked_are_those_of_every_layer() -> None:
    """A typo is found by checking them against the roles."""

    @get("/a", guards=[PermissionsRequiredGuard("post:read", "post:edit")])
    async def a() -> dict:
        return {}

    @get("/b", guards=[RolesRequiredGuard("editor")])
    async def b() -> dict:
        return {}

    router = Router(
        "/admin", route_handlers=[b], guards=[PermissionsRequiredGuard("project:raed")]
    )
    app = Litestar(route_handlers=[a, router])

    asked = permissions_asked(app)

    assert asked == {"post:read", "post:edit", "project:raed"}
    assert ungranted(asked, [_role("editor", "post:*", "project:read")]) == {
        "project:raed"
    }
