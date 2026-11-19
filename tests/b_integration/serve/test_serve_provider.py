"""`neozen serve` as an OpenID Connect provider: a client app signs a user in."""

from __future__ import annotations

import base64
import hashlib
import html
import re
import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
import pytest
from litestar import Litestar
from litestar.testing import TestClient
from pwdlib import PasswordHash

from neozen.config.types import OAuthServerConfig
from neozen.core.oauth.client_service import OAuthClientService
from neozen.serve import ServeConfig, build_serve_app
from neozen.storage.sqlalchemy import SubjectRepository
from neozen.storage.sqlalchemy.oauth_repositories import OAuthClientRepository
from tests.b_integration.admin.conftest import SECRET_KEY

ISSUER = "https://auth.test"
REDIRECT_URI = "https://app.example/callback"
PASSWORD = "a long enough password"


class Provider:
    """The serve app, with a user and a client created at startup."""

    def __init__(self, tmp_path: Path) -> None:
        self.app = build_serve_app(
            ServeConfig(
                db_url=f"sqlite+aiosqlite:///{tmp_path}/neozen.db",
                secret_key=SECRET_KEY,
                cookie_secure=False,
                session_dir=str(tmp_path / "sessions"),
                bootstrap_admin=False,
                oauth_server=OAuthServerConfig(
                    enabled=True,
                    issuer=ISSUER,
                    signing_key_file=str(tmp_path / "signing.pem"),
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


def test_a_client_app_signs_a_user_in_through_neozen_serve(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    verifier, challenge = _pkce()
    with TestClient(provider.app, base_url=ISSUER) as http:
        authorize = "/oauth/authorize?" + urlencode({
            "response_type": "code",
            "client_id": provider.client_id,
            "redirect_uri": REDIRECT_URI,
            "scope": "openid email",
            "state": "xyz",
            "nonce": "n-1",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })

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
        assert signed_in.headers["location"] == authorize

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
        userinfo = http.get(
            "/userinfo", headers={"Authorization": f"Bearer {tokens['access_token']}"}
        ).json()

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


@pytest.mark.parametrize("password", ["wrong", PASSWORD])
def test_a_wrong_password_or_an_admin_session_signs_nobody_in(
    tmp_path: Path, password: str
) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:
        form = _hidden(http.get("/signin").text)
        http.post(
            "/signin",
            data={**form, "email": "alice@example.com", "password": password},
        )
        console = http.get("/", follow_redirects=False)

    # Signed in as an end user or not, the console wants an admin.
    assert console.status_code in {302, 303}
    assert "/login" in console.headers["location"]
