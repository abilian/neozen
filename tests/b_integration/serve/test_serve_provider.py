"""`neozen serve` as an OpenID Connect provider: a client app signs a user in."""

from __future__ import annotations

import base64
import hashlib
import html
import re
import secrets
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit

import httpx
import jwt
import pytest
from litestar import Litestar
from litestar.testing import TestClient
from pwdlib import PasswordHash

from neozen.config.types import OAuthServerConfig
from neozen.core.oauth.client_service import OAuthClientService
from neozen.serve import ServeConfig, build_serve_app
from neozen.storage.sqlalchemy import SessionServiceFactory, SubjectRepository
from neozen.storage.sqlalchemy.oauth_repositories import OAuthClientRepository
from tests.b_integration.admin.conftest import SECRET_KEY

ISSUER = "https://auth.test"
REDIRECT_URI = "https://app.example/callback"
PASSWORD = "a long enough password"


class Provider:
    """The serve app, with a user and a client created at startup."""

    def __init__(
        self, tmp_path: Path, *, db_url: str | None = None, **oauth_server: Any
    ) -> None:
        self.app = build_serve_app(
            ServeConfig(
                db_url=db_url or f"sqlite+aiosqlite:///{tmp_path}/neozen.db",
                secret_key=SECRET_KEY,
                cookie_secure=False,
                session_dir=str(tmp_path / "sessions"),
                bootstrap_admin=False,
                oauth_server=OAuthServerConfig(
                    enabled=True,
                    issuer=ISSUER,
                    signing_key_file=str(tmp_path / "signing.pem"),
                    **oauth_server,
                ),
            )
        )
        self.app.on_startup.append(self._create_user_and_client)
        self.client_id = ""
        self.client_secret = ""

    async def _create_user_and_client(self, app: Litestar) -> None:
        async with app.state.session_factory() as session:
            await SubjectRepository(session=session).create(
                id="alice",
                email="alice@example.com",
                hashed_password=PasswordHash.recommended().hash(PASSWORD),
            )
            clients = OAuthClientService(
                OAuthClientRepository(session=session), PasswordHash.recommended()
            )
            client, credentials = await clients.create_client(
                "app",
                [REDIRECT_URI],
                allowed_scopes=["openid", "email"],
                allowed_grant_types=["authorization_code"],
            )
            await session.commit()
        self.client_id = client.client_id
        self.client_secret = credentials.client_secret or ""


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _hidden(page: str) -> dict[str, str]:
    fields = re.findall(r'name="(\w+)" value="([^"]*)"', page)
    return {name: html.unescape(value) for name, value in fields}


def _authorize_url(provider: Provider, challenge: str) -> str:
    return "/oauth/authorize?" + urlencode({
        "response_type": "code",
        "client_id": provider.client_id,
        "redirect_uri": REDIRECT_URI,
        "scope": "openid email",
        "state": "xyz",
        "nonce": "n-1",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })


def _same_request(url: str, other: str) -> bool:
    """The same path and parameters, in any order."""
    (path, _, query), (other_path, _, other_query) = (
        url.partition("?"),
        other.partition("?"),
    )
    return (path, parse_qs(query)) == (other_path, parse_qs(other_query))


def _sign_in(http: TestClient, password: str, next_url: str = "/") -> httpx.Response:
    page = http.get("/signin", params={"next": next_url})
    return http.post(
        "/signin",
        data={**_hidden(page.text), "email": "alice@example.com", "password": password},
        follow_redirects=False,
    )


def test_a_client_app_signs_a_user_in_through_neozen_serve(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    verifier, challenge = _pkce()
    with TestClient(provider.app, base_url=ISSUER) as http:
        authorize = _authorize_url(provider, challenge)

        # Not signed in: to the sign-in page, and back.
        to_signin = http.get(authorize, follow_redirects=False)
        assert to_signin.status_code in {302, 303}
        signin_page = http.get(to_signin.headers["location"])
        form = _hidden(signin_page.text)
        signed_in = http.post(
            "/signin",
            data={**form, "email": "alice@example.com", "password": PASSWORD},
            follow_redirects=False,
        )
        assert _same_request(signed_in.headers["location"], authorize)

        # The consent page, then the code.
        consent = http.get(authorize)
        assert "app" in consent.text
        approved = http.post(
            "/oauth/authorize",
            data={**_hidden(consent.text), "approved": "true"},
            follow_redirects=False,
        )
        callback = urlsplit(approved.headers["location"])
        query = parse_qs(callback.query)
        assert query["state"] == ["xyz"]

        tokens = http.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": query["code"][0],
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
                "client_id": provider.client_id,
                "client_secret": provider.client_secret,
            },
        ).json()

        discovery = http.get("/.well-known/openid-configuration").json()
        keys = http.get("/.well-known/jwks.json").json()
        bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
        got = http.get("/userinfo", headers=bearer)
        posted = http.post("/userinfo", headers=bearer)  # OIDC Core §5.3.1
        userinfo = got.json()

    assert discovery["issuer"] == ISSUER
    header = jwt.get_unverified_header(tokens["id_token"])
    key = next(k for k in keys["keys"] if k["kid"] == header["kid"])
    claims = jwt.decode(
        tokens["id_token"],
        jwt.PyJWK(key).key,
        algorithms=["RS256"],
        audience=provider.client_id,
        issuer=ISSUER,
    )
    assert (claims["sub"], claims["nonce"]) == ("alice", "n-1")
    assert userinfo["email"] == "alice@example.com"
    assert (got.status_code, posted.status_code) == (200, 200)
    assert posted.json() == userinfo
    assert posted.headers["cache-control"] == "no-store"


def test_a_posted_authorization_request_comes_back_after_signing_in(
    tmp_path: Path,
) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        authorize = _authorize_url(provider, _pkce()[1])
        path, _, query = authorize.partition("?")
        posted = http.post(path, data=dict(parse_qsl(query)), follow_redirects=False)
        back = _sign_in(
            http, PASSWORD, _hidden(http.get(posted.headers["location"]).text)["next"]
        )
        consent = http.get(back.headers["location"])
        posted_again = http.post(path, data=dict(parse_qsl(query)))

    assert _same_request(back.headers["location"], authorize)
    assert (consent.status_code, posted_again.status_code) == (200, 200)
    assert "consent_token" in posted_again.text


@pytest.mark.parametrize("password", ["wrong", PASSWORD])
def test_no_end_user_sign_in_opens_the_console(tmp_path: Path, password: str) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        _sign_in(http, password)
        console = http.get("/", follow_redirects=False)

    # Signed in as an end user or not, the console wants an admin.
    assert console.status_code in {302, 303}
    assert "/login" in console.headers["location"]


def test_signing_in_gives_the_session_a_new_id(tmp_path: Path) -> None:
    """Session fixation: an ID planted before the sign-in must not carry it."""
    provider = Provider(tmp_path)
    cookie = provider.app.state.config.cookie_name
    with TestClient(provider.app, base_url=ISSUER) as http:
        _sign_in(http, "wrong")  # the session now has an ID
        planted = http.cookies[cookie]
        _sign_in(http, PASSWORD)

        assert http.cookies[cookie] != planted


def test_a_failed_sign_in_keeps_the_whole_way_back(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        authorize = _authorize_url(provider, _pkce()[1])
        again = http.get(_sign_in(http, "wrong", authorize).headers["location"])

        assert _hidden(again.text)["next"] == authorize


def test_a_password_change_ends_the_end_users_sign_in(tmp_path: Path) -> None:
    provider = Provider(tmp_path)

    async def change_password() -> None:
        async with provider.app.state.session_factory() as session:
            subjects = SubjectRepository(session=session)
            alice = await subjects.get_one_by(id="alice")
            new = PasswordHash.recommended().hash("another long password")
            await subjects.update_obj(alice, hashed_password=new)
            await session.commit()

    with TestClient(provider.app, base_url=ISSUER) as http:
        authorize = _authorize_url(provider, _pkce()[1])
        _sign_in(http, PASSWORD)
        signed_in = http.get(authorize, follow_redirects=False)
        http.blocking_portal.call(change_password)
        after = http.get(authorize, follow_redirects=False)

    assert signed_in.status_code == 200, signed_in.text  # the consent page
    assert after.headers["location"].startswith("/signin")


def _authorize_status(http: TestClient, provider: Provider) -> str:
    """Where an authorization request goes: "consent", or "signin"."""
    reply = http.get(_authorize_url(provider, _pkce()[1]), follow_redirects=False)
    if reply.status_code == 200:
        return "consent"
    assert "/signin" in reply.headers["location"], reply.headers
    return "signin"


def test_revoking_the_subjects_sessions_ends_the_sign_in(tmp_path: Path) -> None:
    """The console's "Revoke sessions" and a password reset end it too."""
    provider = Provider(tmp_path)

    async def revoke() -> None:
        sessions = SessionServiceFactory(provider.app.state.session_factory, SECRET_KEY)
        await sessions.revoke_all_sessions("alice")

    with TestClient(provider.app, base_url=ISSUER) as http:
        _sign_in(http, PASSWORD)
        before = _authorize_status(http, provider)
        http.blocking_portal.call(revoke)
        after = _authorize_status(http, provider)

    assert (before, after) == ("consent", "signin")


def test_one_sign_in_limit_for_both_doors(tmp_path: Path) -> None:
    """Five wrong passwords in all, here or at the console: then even the
    right one is refused for a while."""
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        for _ in range(3):
            _sign_in(http, "wrong")
        for _ in range(2):
            page = http.get("/login")
            http.post(
                "/login",
                data={
                    **_hidden(page.text),
                    "email": "alice@example.com",
                    "password": "wrong",
                },
            )
        _sign_in(http, PASSWORD)
        status = _authorize_status(http, provider)

    assert status == "signin"


def test_a_disabled_account_is_refused_with_the_right_password(
    tmp_path: Path,
) -> None:
    provider = Provider(tmp_path)

    async def disable() -> None:
        async with provider.app.state.session_factory() as session:
            subjects = SubjectRepository(session=session)
            alice = await subjects.get_one_by(id="alice")
            await subjects.update_obj(alice, is_active=False)
            await session.commit()

    with TestClient(provider.app, base_url=ISSUER) as http:
        http.blocking_portal.call(disable)
        _sign_in(http, PASSWORD)
        status = _authorize_status(http, provider)

    assert status == "signin"


def test_next_cannot_leave_the_site(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        reply = _sign_in(http, PASSWORD, "//evil.test/x")

    assert reply.headers["location"] == "/"


def test_prompt_login_asks_a_signed_in_user_again(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    verifier, challenge = _pkce()
    with TestClient(provider.app, base_url=ISSUER) as http:
        first = _sign_in(http, PASSWORD)
        authorize = _authorize_url(provider, challenge) + "&prompt=login"
        to_signin = http.get(authorize, follow_redirects=False)
        next_url = parse_qs(urlsplit(to_signin.headers["location"]).query)["next"][0]
        skipped = http.get(next_url, follow_redirects=False)  # not signing in
        before = int(time.time())
        back = _sign_in(http, PASSWORD, next_url)
        consent = http.get(back.headers["location"])
        approved = http.post(
            "/oauth/authorize",
            data={**_hidden(consent.text), "approved": "true"},
            follow_redirects=False,
        )
        code = parse_qs(urlsplit(approved.headers["location"]).query)["code"][0]
        tokens = http.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
                "client_id": provider.client_id,
                "client_secret": provider.client_secret,
            },
        ).json()

    assert first.headers["location"] == "/"
    assert to_signin.headers["location"].startswith("/signin")
    assert skipped.headers["location"].startswith("/signin")
    claims = jwt.decode(tokens["id_token"], options={"verify_signature": False})
    assert claims["auth_time"] >= before
