"""Token and revocation responses: no caching, RFC 6749 §5.2 status codes."""

from __future__ import annotations

import base64
from contextlib import nullcontext
from typing import Any, cast

import pytest
from flask import Flask
from litestar import Litestar
from litestar.testing import TestClient as LitestarClient
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient as StarletteClient

from neozen.core.oauth.exceptions import (
    TokenError,
    TokenInvalidClientError,
    TokenInvalidRequestError,
)
from neozen.ext.flask.oauth import _form_handler as flask_handler
from neozen.ext.litestar.oauth import _form_handler as litestar_handler
from neozen.ext.starlette.oauth import _form_handler as starlette_handler
from neozen.web.oauth.http import (
    FormReply,
    OAuthEndpoints,
    revocation_reply,
    token_reply,
)


class Tokens:
    def to_dict(self) -> dict[str, Any]:
        return {"access_token": "secret", "token_type": "Bearer"}


class StubTokenEndpoint:
    """Returns tokens, or raises the configured error."""

    def __init__(self, error: TokenError | None = None) -> None:
        self.error = error

    async def __call__(self, payload: dict, **_: Any) -> Tokens:
        if self.error:
            raise self.error
        return Tokens()


def _post(
    framework: str, path: str, reply: FormReply, endpoint: StubTokenEndpoint
) -> Any:
    stub = cast("Any", endpoint)
    endpoints = OAuthEndpoints(stub, stub, stub, transaction=nullcontext)
    data = {"grant_type": "x", "token": "x"}
    if framework == "litestar":
        app = Litestar(route_handlers=[litestar_handler(path, reply, endpoints)])
        with LitestarClient(app) as client:
            return client.post(path, data=data)
    if framework == "starlette":
        routes = [Route(path, starlette_handler(reply, endpoints), methods=["POST"])]
        with StarletteClient(Starlette(routes=routes)) as client:
            return client.post(path, data=data)
    flask_app = Flask(__name__)
    flask_app.add_url_rule(
        path, view_func=flask_handler(reply, endpoints), methods=["POST"]
    )
    return flask_app.test_client().post(path, data=data)


def _post_token(framework: str, endpoint: StubTokenEndpoint) -> Any:
    return _post(framework, "/token", token_reply, endpoint)


FRAMEWORKS = ["litestar", "starlette", "flask"]


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_success_is_not_cacheable(framework: str) -> None:
    response = _post_token(framework, StubTokenEndpoint())
    assert response.status_code == 200
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Pragma"] == "no-cache"


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_invalid_client_is_401_with_challenge(framework: str) -> None:
    response = _post_token(framework, StubTokenEndpoint(TokenInvalidClientError()))
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Basic")
    assert response.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_other_errors_are_400(framework: str) -> None:
    response = _post_token(framework, StubTokenEndpoint(TokenInvalidRequestError("x")))
    assert response.status_code == 400
    assert response.headers["Cache-Control"] == "no-store"


def _post_revoke(framework: str, endpoint: StubTokenEndpoint) -> Any:
    return _post(framework, "/revoke", revocation_reply, endpoint)


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_revocation_invalid_request_is_400(framework: str) -> None:
    error = TokenInvalidRequestError("x")
    response = _post_revoke(framework, StubTokenEndpoint(error))
    assert response.status_code == 400


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_revocation_invalid_client_is_401_with_challenge(framework: str) -> None:
    response = _post_revoke(framework, StubTokenEndpoint(TokenInvalidClientError()))
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Basic")


def test_litestar_token_endpoint_works_with_csrf_on() -> None:
    """OAuth clients send no CSRF token."""
    from litestar.config.csrf import CSRFConfig  # noqa: PLC0415

    stub = cast("Any", StubTokenEndpoint())
    endpoints = OAuthEndpoints(stub, stub, stub, transaction=nullcontext)
    app = Litestar(
        route_handlers=[litestar_handler("/token", token_reply, endpoints)],
        csrf_config=CSRFConfig(secret="0123456789abcdef0123456789abcdef"),
    )
    with LitestarClient(app) as client:
        assert client.post("/token", data={"grant_type": "x"}).status_code == 200


class _NeedsLogin:
    async def handle_authorization_request(self, payload, subject, *, auth_time):
        from neozen.web.oauth import AuthorizationResponse  # noqa: PLC0415

        if subject is None:
            return AuthorizationResponse(requires_login=True, login_params=payload)
        return AuthorizationResponse(redirect_uri="https://app/cb", code="c")


def test_litestar_awaits_an_async_subject_getter() -> None:
    """A coroutine is truthy: it must not pass for a signed-in subject."""
    from neozen.ext.litestar.oauth import (  # noqa: PLC0415
        _authorization_answer,
        _create_authorize_handler,
        _next_login_redirect,
    )

    async def nobody(request: object) -> None:
        return None

    handler = _create_authorize_handler(
        _authorization_answer(
            cast("Any", _NeedsLogin()),
            nobody,
            _next_login_redirect("/login"),
            None,
            nullcontext,
        )
    )
    app = Litestar(route_handlers=[handler])
    with LitestarClient(app) as client:
        response = client.get("/authorize", follow_redirects=False)
    assert response.headers["location"] == "/login?next=%2Fauthorize"


@pytest.mark.parametrize("framework", FRAMEWORKS)
def test_the_app_can_send_visitors_to_its_own_sign_in(framework: str) -> None:
    """Every adapter takes a `login_redirect`, given the authorization params."""
    from flask import redirect as flask_redirect  # noqa: PLC0415
    from litestar.response import Redirect  # noqa: PLC0415
    from starlette.responses import RedirectResponse  # noqa: PLC0415

    from neozen.ext.flask.oauth import create_oauth_blueprint  # noqa: PLC0415
    from neozen.ext.litestar.oauth import create_oauth_router  # noqa: PLC0415
    from neozen.ext.starlette.oauth import create_oauth_routes  # noqa: PLC0415

    services: dict[str, Any] = {
        "client_service": None,
        "token_service": None,
        "authorization_endpoint": _NeedsLogin(),
        "transaction": nullcontext,
    }
    url = "/elsewhere?client=app"

    def to(params: dict[str, Any]) -> str:
        return f"/elsewhere?client={params['client_id']}"

    if framework == "litestar":
        router = create_oauth_router(
            **services, login_redirect=lambda _, params: Redirect(to(params))
        )
        with LitestarClient(Litestar(route_handlers=[router])) as client:
            response = client.get(
                "/oauth/authorize?client_id=app", follow_redirects=False
            )
    elif framework == "starlette":
        routes = create_oauth_routes(
            **services,
            login_redirect=lambda _, params: RedirectResponse(to(params), 302),
        )
        with StarletteClient(Starlette(routes=routes)) as client:
            response = client.get("/authorize?client_id=app", follow_redirects=False)
    else:
        flask_app = Flask(__name__)
        flask_app.register_blueprint(
            create_oauth_blueprint(
                **services, login_redirect=lambda params: flask_redirect(to(params))
            )
        )
        response = flask_app.test_client().get("/authorize?client_id=app")
    assert response.headers["location"] == url


@pytest.mark.anyio
async def test_no_work_is_started_when_the_transaction_cannot_begin() -> None:
    from contextlib import asynccontextmanager  # noqa: PLC0415

    from neozen.web.oauth.http import in_transaction  # noqa: PLC0415

    @asynccontextmanager
    async def broken() -> Any:
        msg = "database down"
        raise RuntimeError(msg)
        yield

    started = []

    async def work() -> None:
        started.append(True)

    with pytest.raises(RuntimeError, match="database down"):
        await in_transaction(broken, work)
    assert started == []


@pytest.mark.anyio
@pytest.mark.parametrize("reply", [token_reply, revocation_reply])
async def test_two_client_authentication_methods_are_refused(
    reply: FormReply,
) -> None:
    """RFC 6749 §2.3: a client uses one method per request."""
    stub = cast("Any", StubTokenEndpoint())
    endpoints = OAuthEndpoints(stub, stub, stub, transaction=nullcontext)
    basic = "Basic " + base64.b64encode(b"app:secret").decode()

    answer = await reply(endpoints, {"token": "x", "client_secret": "secret"}, basic)

    assert answer.status == 401
    assert answer.body == {
        "error": "invalid_client",
        "error_description": "Use one client authentication method: "
        "HTTP Basic or client_secret in the body, not both.",
    }
