"""Litestar rate-limit middleware, set up as its docstring says."""

from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from litestar import Litestar, Request, get, post
from litestar.datastructures import State
from litestar.testing import TestClient

from neozen.core.security import InMemoryRateLimitStore, RateLimitConfig, RateLimiter
from neozen.ext.litestar import NeoZenConfig, NeoZenPlugin
from neozen.ext.litestar.rate_limit import (
    RateLimitGuard,
    RateLimitMiddleware,
    report_login,
)


@get("/", sync_to_thread=False)
def index() -> str:
    return "ok"


def test_limiter_from_app_state_limits_requests() -> None:
    limiter = RateLimiter(
        RateLimitConfig(max_attempts=2, window=timedelta(minutes=1)),
        InMemoryRateLimitStore(),
    )
    app = Litestar(
        route_handlers=[index],
        middleware=[RateLimitMiddleware],
        state=State({"rate_limiter": limiter}),
    )
    with TestClient(app) as client:
        statuses = [client.get("/").status_code for _ in range(3)]
    assert statuses == [200, 200, 429]


def test_missing_limiter_is_an_error_not_a_free_pass() -> None:
    app = Litestar(route_handlers=[index], middleware=[RateLimitMiddleware])
    with TestClient(app) as client:
        assert client.get("/").status_code == 500


class _NoSessions:
    async def validate_session(self, token: str, **_: Any) -> Any:
        return SimpleNamespace(subject_id="s1")


def _sign_in_client(*, report: bool | None) -> TestClient:
    limiter = RateLimiter(RateLimitConfig(max_attempts=3), InMemoryRateLimitStore())

    @post("/login", guards=[RateLimitGuard(limiter, action="login")])
    async def login(request: Request) -> dict[str, str]:
        if report is not None:
            report_login(request, success=report)
        return {"page": "form"}

    async def load(_: str) -> None:
        return None

    config = NeoZenConfig(
        session_service=_NoSessions(),  # type: ignore[arg-type]
        subject_loader=load,
    )
    return TestClient(Litestar([login], plugins=[NeoZenPlugin(config)]))


@pytest.mark.parametrize("report", [False, None])
def test_sign_in_failures_are_counted(report: bool | None) -> None:
    with _sign_in_client(report=report) as client:
        statuses = [client.post("/login").status_code for _ in range(5)]
    assert statuses[0] == 201
    assert statuses[-1] == 429


def test_a_reported_success_does_not_count() -> None:
    with _sign_in_client(report=True) as client:
        statuses = [client.post("/login").status_code for _ in range(5)]
    assert statuses == [201] * 5
