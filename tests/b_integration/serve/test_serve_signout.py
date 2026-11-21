"""`neozen serve`: end users sign out, on its page or from a client app."""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from litestar import Litestar
from litestar.testing import TestClient

from neozen.core.oidc.logout_token import BACKCHANNEL_LOGOUT_EVENT as BACKCHANNEL_EVENT
from neozen.storage.sqlalchemy.oauth_repositories import OAuthClientRepository
from tests.b_integration.serve.test_serve_provider import (
    ISSUER,
    PASSWORD,
    REDIRECT_URI,
    Provider,
    _authorize_url,
    _hidden,
    _pkce,
    _sign_in,
)


def _id_token(http: TestClient, provider: Provider) -> str:
    """Sign in and consent, as a client app's user would: the ID token."""
    verifier, challenge = _pkce()
    _sign_in(http, PASSWORD)
    consent = http.get(_authorize_url(provider, challenge))
    approved = http.post(
        "/oauth/authorize",
        data={**_hidden(consent.text), "approved": "true"},
        follow_redirects=False,
    )
    code = parse_qs(urlsplit(approved.headers["location"]).query)["code"][0]
    return http.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
            "client_id": provider.client_id,
            "client_secret": provider.client_secret,
        },
    ).json()["id_token"]


def _signed_in(http: TestClient, provider: Provider) -> bool:
    """Whether an authorization request is answered, not sent to sign in."""
    answer = http.get(_authorize_url(provider, _pkce()[1]), follow_redirects=False)
    return "/signin" not in answer.headers.get("location", "")


def test_discovery_lists_the_end_session_endpoint(tmp_path: Path) -> None:
    with TestClient(Provider(tmp_path).app, base_url=ISSUER) as http:
        discovery = http.get("/.well-known/openid-configuration").json()

    assert discovery["end_session_endpoint"] == f"{ISSUER}/oauth/end_session"


def test_signing_out_on_the_page_ends_the_sign_in(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        _sign_in(http, PASSWORD)
        assert _signed_in(http, provider)

        page = http.get("/signout")
        signed_out = http.post("/signout", data=_hidden(page.text))

        assert "You are signed out" in signed_out.text
        assert not _signed_in(http, provider)


def test_a_sign_out_post_without_the_csrf_token_is_refused(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        _sign_in(http, PASSWORD)
        refused = http.post("/signout", data={})

        assert refused.status_code == 403
        assert _signed_in(http, provider)


def test_a_client_app_signs_its_user_out_with_its_id_token(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        id_token = _id_token(http, provider)
        answer = http.get(
            "/oauth/end_session?"
            + urlencode({
                "id_token_hint": id_token,
                "post_logout_redirect_uri": REDIRECT_URI,
                "state": "s-1",
            }),
            follow_redirects=False,
        )

        assert answer.status_code == 303
        assert answer.headers["location"] == f"{REDIRECT_URI}?state=s-1"
        assert not _signed_in(http, provider)


def test_without_a_hint_the_user_is_asked_first(tmp_path: Path) -> None:
    """Else any site could sign them out with a link (logout CSRF)."""
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        _sign_in(http, PASSWORD)
        query = {
            "client_id": provider.client_id,
            "post_logout_redirect_uri": REDIRECT_URI,
            "state": "s-1",
        }
        question = http.get("/oauth/end_session?" + urlencode(query))
        assert "app</strong> asks to sign you out" in question.text
        assert _signed_in(http, provider)

        confirmed = http.post(
            "/signout", data=_hidden(question.text), follow_redirects=False
        )

        assert confirmed.headers["location"] == f"{REDIRECT_URI}?state=s-1"
        assert not _signed_in(http, provider)


def test_an_unregistered_redirect_uri_is_refused(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        id_token = _id_token(http, provider)
        answer = http.get(
            "/oauth/end_session?"
            + urlencode({
                "id_token_hint": id_token,
                "post_logout_redirect_uri": "https://evil.example/",
            }),
            follow_redirects=False,
        )

        assert answer.status_code == 400
        assert _signed_in(http, provider)


def test_signing_out_ends_the_neozen_session_too(tmp_path: Path) -> None:
    """The token kept in the cookie session stops working, copied or not."""
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        _sign_in(http, PASSWORD)
        cookie = provider.app.state.config.cookie_name
        before = http.cookies[cookie]
        page = http.get("/signout")
        http.post("/signout", data=_hidden(page.text))
        # Replaying the cookie from before the sign-out.
        http.cookies.set(cookie, before)

        assert not _signed_in(http, provider)


BACKCHANNEL_URI = "https://app.example/backchannel"


class _Recorder:
    """The app's back-channel endpoint: what NeoZen posts to it."""

    def __init__(self, *, fail: bool = False) -> None:
        self.posts: list[httpx.Request] = []
        self.fail = fail

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.fail:
            msg = "the app is down"
            raise httpx.ConnectError(msg, request=request)
        self.posts.append(request)
        return httpx.Response(200)


def _with_backchannel(provider: Provider) -> None:
    async def register(app: Litestar) -> None:
        async with app.state.session_factory() as session:
            repository = OAuthClientRepository(session=session)
            client = await repository.get_one_by(client_id=provider.client_id)
            await repository.update_obj(client, backchannel_logout_uri=BACKCHANNEL_URI)
            await session.commit()

    provider.app.on_startup.append(register)


def test_signing_out_tells_the_apps_over_the_back_channel(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    _with_backchannel(provider)
    recorder = _Recorder()
    with TestClient(provider.app, base_url=ISSUER) as http:
        provider.app.state.backchannel_http = httpx.AsyncClient(
            transport=httpx.MockTransport(recorder)
        )
        _id_token(http, provider)  # alice uses the app
        discovery = http.get("/.well-known/openid-configuration").json()
        keys = http.get("/.well-known/jwks.json").json()
        page = http.get("/signout")
        http.post("/signout", data=_hidden(page.text))

    assert discovery["backchannel_logout_supported"] is True
    [posted] = recorder.posts
    assert str(posted.url) == BACKCHANNEL_URI
    token = parse_qs(posted.content.decode())["logout_token"][0]
    header = jwt.get_unverified_header(token)
    claims = jwt.decode(
        token,
        jwt.PyJWK(next(k for k in keys["keys"] if k["kid"] == header["kid"])).key,
        algorithms=["RS256"],
        audience=provider.client_id,
        issuer=ISSUER,
    )
    assert header["typ"] == "logout+jwt"
    assert claims["sub"] == "alice"
    assert BACKCHANNEL_EVENT in claims["events"]
    assert "nonce" not in claims


def test_an_app_without_a_back_channel_gets_nothing(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    recorder = _Recorder()
    with TestClient(provider.app, base_url=ISSUER) as http:
        provider.app.state.backchannel_http = httpx.AsyncClient(
            transport=httpx.MockTransport(recorder)
        )
        _id_token(http, provider)
        page = http.get("/signout")
        http.post("/signout", data=_hidden(page.text))

    assert recorder.posts == []


def test_an_unreachable_app_doesnt_stop_the_sign_out(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    provider = Provider(tmp_path)
    _with_backchannel(provider)
    with TestClient(provider.app, base_url=ISSUER) as http:
        provider.app.state.backchannel_http = httpx.AsyncClient(
            transport=httpx.MockTransport(_Recorder(fail=True))
        )
        # The app's logging setup, at startup, replaced the root's handlers.
        logger = logging.getLogger("neozen.serve.backchannel")
        logger.addHandler(caplog.handler)
        try:
            _id_token(http, provider)
            page = http.get("/signout")
            signed_out = http.post("/signout", data=_hidden(page.text))
        finally:
            logger.removeHandler(caplog.handler)

        assert "You are signed out" in signed_out.text
        assert not _signed_in(http, provider)
    assert "Back-channel logout to" in caplog.text
