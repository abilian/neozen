"""Role and permission guards, through each framework's own stack."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any

import pytest
from litestar import Litestar, get
from litestar.testing import TestClient as LitestarClient
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.testclient import TestClient as StarletteClient

from neozen.core.authz.models import Role
from neozen.core.security.rate_limit import RateLimitConfig, RateLimiter
from neozen.core.security.rate_limit_store import InMemoryRateLimitStore
from neozen.core.session import SessionNotFoundError
from neozen.ext.litestar import NeoZenConfig, NeoZenPlugin
from neozen.ext.litestar.guards import (
    PermissionsRequiredGuard,
    RolesRequiredGuard,
)
from neozen.ext.starlette import (
    NeoZenBackend,
    NeoZenMiddleware,
    login_required,
    permissions_required,
    roles_required,
)
from neozen.ext.starlette.rate_limit import LoginRateLimitMiddleware, report_login

COOKIE = {"neozen_session": "good"}
FRAMEWORKS = ["starlette", "litestar"]


class StubSessions:
    async def validate_session(self, token: str, **_: Any) -> Any:
        if token != "good":
            raise SessionNotFoundError
        return SimpleNamespace(subject_id="u1")


@dataclass
class HostUser:
    id: str = "u1"
    roles: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)


@dataclass
class StubRoles:
    held: list[Role]

    async def get_roles(self, subject_id: str) -> list[Role]:
        return self.held


def _role(name: str, *permissions: str) -> Role:
    return Role(id=name, name=name, permissions=frozenset(permissions))


def _starlette(user: HostUser | None, role_service: Any) -> StarletteClient:
    async def load(_: str) -> HostUser | None:
        return user

    backend = NeoZenBackend(
        session_service=StubSessions(),  # type: ignore[arg-type]
        subject_loader=load,  # type: ignore[arg-type]
        cookie_secure=False,
        role_service=role_service,
    )

    async def ok(request: Request) -> Response:
        return JSONResponse({})

    routes = [
        Route("/login-only", login_required(ok)),
        Route("/role", roles_required("editor")(ok)),
        Route("/permission", permissions_required("post:read")(ok)),
    ]
    app = Starlette(
        routes=routes, middleware=[Middleware(NeoZenMiddleware, backend=backend)]
    )
    return StarletteClient(app)


def _litestar(user: HostUser | None, role_service: Any) -> LitestarClient:
    async def load(_: str) -> HostUser | None:
        return user

    config = NeoZenConfig(
        session_service=StubSessions(),  # type: ignore[arg-type]
        subject_loader=load,  # type: ignore[arg-type]
        cookie_secure=False,
        role_service=role_service,
    )

    @get("/role", guards=[RolesRequiredGuard("editor")])
    async def role() -> dict:
        return {}

    @get("/permission", guards=[PermissionsRequiredGuard("post:read")])
    async def permission() -> dict:
        return {}

    app = Litestar(route_handlers=[role, permission], plugins=[NeoZenPlugin(config)])
    return LitestarClient(app)


def _status(framework: str, path: str, user: Any, roles: Any = None) -> int:
    make = _starlette if framework == "starlette" else _litestar
    with make(user, roles) as client:
        client.cookies.update(COOKIE)
        return client.get(path, follow_redirects=False).status_code


@pytest.mark.parametrize("framework", FRAMEWORKS)
@pytest.mark.parametrize("path", ["/role", "/permission"])
class TestWithoutARoleService:
    def test_nobody_signed_in_is_refused(self, framework: str, path: str) -> None:
        assert _status(framework, path, None) == 401

    def test_user_without_the_grant_is_forbidden(
        self, framework: str, path: str
    ) -> None:
        assert _status(framework, path, HostUser()) == 403

    def test_user_with_the_grant_gets_in(self, framework: str, path: str) -> None:
        user = HostUser(roles=["editor"], permissions=["post:read"])
        assert _status(framework, path, user) == 200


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
