"""An app signs in through `neozen serve` with NeoZen's OIDC relying party."""

from __future__ import annotations

import typing
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import anyio
import httpx
from litestar.testing import TestClient

from neozen.core.oauth_client import (
    CallbackResult,
    OAuthClientService,
    OIDCProvider,
)
from tests.a_unit.core.oauth_client.test_oauth_client import (
    MockOAuthState,
    MockSocialAccount,
)
from tests.b_integration.serve.test_serve_provider import (
    ISSUER,
    PASSWORD,
    REDIRECT_URI,
    Provider,
    _hidden,
    _sign_in,
)
from tests.conftest import MockStorage


class _Backchannel:
    """The relying party's HTTP client, reaching the provider in process."""

    def __init__(self, http: TestClient) -> None:
        self.http = http

    async def get(self, url: str, **kwargs: typing.Any) -> httpx.Response:
        return self.http.get(url, **kwargs)

    async def post(self, url: str, **kwargs: typing.Any) -> httpx.Response:
        return self.http.post(url, **kwargs)


def test_an_app_signs_a_user_in_from_a_verified_id_token(tmp_path: Path) -> None:
    provider = Provider(tmp_path)
    with TestClient(provider.app, base_url=ISSUER) as http:

        async def sign_in() -> CallbackResult:
            rp = await OIDCProvider.discover(
                ISSUER,
                provider.client_id,
                provider.client_secret,
                http_client=_Backchannel(http),
                scopes=["email"],
            )
            service = OAuthClientService(
                state_repository=MockStorage(MockOAuthState, []),
                social_account_repository=MockStorage(MockSocialAccount, []),
            )
            service.register_provider_instance(rp)
            begun = await service.begin_authorization("oidc", REDIRECT_URI)

            # The user's browser: signs in on the provider, consents.
            _sign_in(http, PASSWORD)
            consent = http.get(begun.authorization_url)
            approved = http.post(
                "/oauth/authorize",
                data={**_hidden(consent.text), "approved": "true"},
                follow_redirects=False,
            )
            query = parse_qs(urlsplit(approved.headers["location"]).query)

            return await service.handle_callback(
                "oidc", query["code"][0], query["state"][0], browser_state=begun.state
            )

        result = anyio.run(sign_in)

    assert result.user_info.provider_user_id == "alice"
    assert result.user_info.email == "alice@example.com"
    assert result.user_info.raw_data["iss"] == ISSUER
