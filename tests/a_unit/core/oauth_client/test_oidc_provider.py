"""OIDCProvider: discovery, and the ID tokens it accepts and refuses."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import typing
from dataclasses import dataclass, field

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from jwt.utils import base64url_encode

from neozen.core.oauth_client import (
    OAuthStateError,
    OAuthTokenError,
    OAuthTokens,
    OAuthUserInfoError,
    OIDCProvider,
)
from neozen.core.oauth_client.providers.oidc import nonce_for

pytestmark = pytest.mark.anyio

ISSUER = "https://idp.example"
CLIENT_ID = "app"
STATE = "the-state"


def _key(kid: str) -> tuple[rsa.RSAPrivateKey, dict[str, typing.Any]]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = json.loads(RSAAlgorithm.to_jwk(private.public_key()))
    return private, {**public, "kid": kid, "use": "sig", "alg": "RS256"}


@dataclass
class FakeIdP:
    """Discovery, JWKS and UserInfo, as an httpx transport."""

    keys: list[dict[str, typing.Any]]
    issuer: str = ISSUER
    userinfo: dict[str, typing.Any] | str | None = None
    jwks_fetches: int = 0
    seen: list[str] = field(default_factory=list)

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.seen.append(path)
        if path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": self.issuer,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "jwks_uri": f"{ISSUER}/jwks",
                    **(
                        {"userinfo_endpoint": f"{ISSUER}/userinfo"}
                        if self.userinfo is not None
                        else {}
                    ),
                },
            )
        if path == "/jwks":
            self.jwks_fetches += 1
            return httpx.Response(200, json={"keys": self.keys})
        if path == "/userinfo":
            if isinstance(self.userinfo, str):
                return httpx.Response(
                    200,
                    content=self.userinfo,
                    headers={"content-type": "application/jwt"},
                )
            return httpx.Response(200, json=self.userinfo)
        return httpx.Response(404)


PRIVATE, PUBLIC = _key("k1")


def _id_token(
    key: rsa.RSAPrivateKey = PRIVATE,
    *,
    kid: str = "k1",
    algorithm: str = "RS256",
    **overrides: typing.Any,
) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "user-1",
        "iat": now,
        "exp": now + 300,
        "nonce": nonce_for(STATE),
        "email": "ada@example.com",
        "email_verified": True,
        "name": "Ada",
        **overrides,
    }
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key, algorithm=algorithm, headers={"kid": kid})


async def _provider(idp: FakeIdP, **kwargs: typing.Any) -> OIDCProvider:
    http = httpx.AsyncClient(transport=httpx.MockTransport(idp.handle))
    return await OIDCProvider.discover(
        ISSUER, CLIENT_ID, "secret", http_client=http, **kwargs
    )


async def _sign_in(provider: OIDCProvider, id_token: str | None):
    return await provider.user_info(
        OAuthTokens(access_token="at", id_token=id_token), state=STATE
    )


async def test_a_valid_id_token_signs_in() -> None:
    provider = await _provider(FakeIdP([PUBLIC]))

    info = await _sign_in(provider, _id_token())

    assert (info.provider_id, info.provider_user_id) == ("oidc", "user-1")
    assert (info.email, info.email_verified, info.display_name) == (
        "ada@example.com",
        True,
        "Ada",
    )
    assert info.raw_data["iss"] == ISSUER


async def test_discovery_sets_the_endpoints_and_asks_for_openid() -> None:
    provider = await _provider(FakeIdP([PUBLIC]), scopes=["email"])

    assert provider.config.token_endpoint == f"{ISSUER}/token"
    assert provider.config.scopes == ["openid", "email"]
    url = provider.get_authorization_url("https://app/cb", STATE)
    assert f"nonce={nonce_for(STATE)}" in url


async def test_a_discovery_document_for_another_issuer_is_refused() -> None:
    with pytest.raises(OAuthTokenError, match="names issuer"):
        await _provider(FakeIdP([PUBLIC], issuer="https://evil.example"))


@pytest.mark.parametrize(
    "token",
    [
        pytest.param(_id_token(_key("k1")[0]), id="signed with another key"),
        pytest.param(_id_token(aud="other-app"), id="for another client"),
        pytest.param(_id_token(iss="https://evil.example"), id="another issuer"),
        pytest.param(
            _id_token(exp=int(time.time()) - 3600, iat=int(time.time()) - 7200),
            id="expired",
        ),
        pytest.param(_id_token(iat=None), id="no iat"),
        pytest.param(
            _id_token(aud=[CLIENT_ID, "other"], azp="other"),
            id="several audiences, issued to another",
        ),
    ],
)
async def test_a_bad_id_token_is_refused(token: str) -> None:
    provider = await _provider(FakeIdP([PUBLIC]))

    with pytest.raises(OAuthTokenError):
        await _sign_in(provider, token)


async def test_alg_none_is_refused() -> None:
    provider = await _provider(FakeIdP([PUBLIC]))
    now = int(time.time())
    token = jwt.encode(
        {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "u",
            "iat": now,
            "exp": now + 60,
            "nonce": nonce_for(STATE),
        },
        "",
        algorithm="none",
        headers={"kid": "k1"},
    )

    with pytest.raises(OAuthTokenError):
        await _sign_in(provider, token)


async def test_hs256_signed_with_the_public_key_is_refused() -> None:
    pem = PRIVATE.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    provider = await _provider(FakeIdP([PUBLIC]))
    now = int(time.time())
    header = base64url_encode(json.dumps({"alg": "HS256", "kid": "k1"}).encode())
    payload = base64url_encode(
        json.dumps({
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "u",
            "iat": now,
            "exp": now + 60,
            "nonce": nonce_for(STATE),
        }).encode()
    )
    signature = base64url_encode(
        hmac.new(pem, header + b"." + payload, hashlib.sha256).digest()
    )
    token = b".".join([header, payload, signature]).decode()

    with pytest.raises(OAuthTokenError):
        await _sign_in(provider, token)


async def test_an_id_token_for_another_sign_in_is_refused() -> None:
    provider = await _provider(FakeIdP([PUBLIC]))

    with pytest.raises(OAuthStateError):
        await _sign_in(provider, _id_token(nonce=nonce_for("another-state")))
    with pytest.raises(OAuthStateError):
        await _sign_in(provider, _id_token(nonce=None))


async def test_no_id_token_is_refused() -> None:
    provider = await _provider(FakeIdP([PUBLIC]))

    with pytest.raises(OAuthTokenError, match="no ID token"):
        await _sign_in(provider, None)


async def test_rotated_keys_are_fetched_again_once() -> None:
    idp = FakeIdP([PUBLIC])
    provider = await _provider(idp)
    await _sign_in(provider, _id_token())
    new_private, new_public = _key("k2")
    idp.keys = [PUBLIC, new_public]

    await _sign_in(provider, _id_token(new_private, kid="k2"))
    await _sign_in(provider, _id_token(new_private, kid="k2"))

    assert idp.jwks_fetches == 2


async def test_an_unknown_key_id_is_refused_after_one_fetch() -> None:
    idp = FakeIdP([PUBLIC])
    provider = await _provider(idp)
    await _sign_in(provider, _id_token())

    with pytest.raises(OAuthTokenError, match="No signing key"):
        await _sign_in(provider, _id_token(kid="k9"))

    assert idp.jwks_fetches == 2


async def test_userinfo_claims_are_added_the_id_tokens_winning() -> None:
    idp = FakeIdP(
        [PUBLIC], userinfo={"sub": "user-1", "name": "Other", "groups": ["a"]}
    )
    provider = await _provider(idp)

    info = await _sign_in(provider, _id_token())

    assert info.display_name == "Ada"
    assert info.raw_data["groups"] == ["a"]


async def test_userinfo_as_a_signed_jwt_is_verified() -> None:
    signed = _id_token(nonce=None, given_name="Ada", email=None)
    idp = FakeIdP([PUBLIC], userinfo=signed)
    provider = await _provider(idp)

    info = await _sign_in(provider, _id_token())

    assert info.raw_data["given_name"] == "Ada"


async def test_userinfo_for_another_subject_is_refused() -> None:
    idp = FakeIdP([PUBLIC], userinfo={"sub": "someone-else"})
    provider = await _provider(idp)

    with pytest.raises(OAuthUserInfoError, match="different subjects"):
        await _sign_in(provider, _id_token())


@pytest.mark.parametrize(("trust_email", "expected"), [(False, False), (True, True)])
async def test_an_email_is_verified_only_when_said_or_trusted(
    trust_email: bool, expected: bool
) -> None:
    provider = await _provider(FakeIdP([PUBLIC]), trust_email=trust_email)

    info = await _sign_in(provider, _id_token(email_verified=None))

    assert info.email_verified is expected


async def test_an_email_the_provider_says_is_unverified_stays_so() -> None:
    provider = await _provider(FakeIdP([PUBLIC]), trust_email=True)

    info = await _sign_in(provider, _id_token(email_verified=False))

    assert info.email_verified is False
