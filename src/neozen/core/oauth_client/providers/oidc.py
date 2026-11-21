"""Signing in through any OpenID Connect provider."""

from __future__ import annotations

import hashlib
import typing
import urllib.parse
from dataclasses import dataclass, field

import jwt

from neozen.core.oauth_client.exceptions import (
    OAuthStateError,
    OAuthTokenError,
    OAuthUserInfoError,
)
from neozen.core.oauth_client.models import (
    OAuthProviderConfig,
    OAuthTokens,
    OAuthUserInfo,
)
from neozen.core.oauth_client.providers.base import OAuthProvider, _transport_errors

# An allowlist, so a token can't choose its algorithm: HS256 would verify
# against the public key, which anyone can read, and "none" against nothing.
SIGNING_ALGORITHMS = ("RS256", "ES256", "PS256")
DEFAULT_SCOPES = ("openid", "email", "profile")
# For the clocks of the provider and the app.
CLOCK_LEEWAY_SECONDS = 60


def nonce_for(state: str) -> str:
    """The nonce of a flow, derived from its state rather than stored.

    The state is single-use and bound to the browser, so an ID token
    issued for another flow carries another nonce.
    """
    return hashlib.sha256(state.encode()).hexdigest()


@dataclass
class OIDCProvider(OAuthProvider):
    """An OpenID Connect provider: its ID tokens are verified.

    Built with `discover`. Signatures are checked against the provider's
    keys (fetched again once for an unknown key id, when it rotates them),
    and the issuer, audience, expiry and nonce against this flow.

    `trust_email`: take the provider's emails as verified when it doesn't
    say (for a provider that verifies them all, as ProConnect does).
    """

    issuer: str = field(kw_only=True)
    jwks_uri: str = field(kw_only=True)
    trust_email: bool = field(default=False, kw_only=True)
    _keys: jwt.PyJWKSet | None = field(default=None, init=False, repr=False)

    @classmethod
    async def discover(
        cls,
        issuer: str,
        client_id: str,
        client_secret: str,
        *,
        http_client: typing.Any,
        provider_id: str = "oidc",
        display_name: str | None = None,
        scopes: typing.Sequence[str] = DEFAULT_SCOPES,
        trust_email: bool = False,
    ) -> OIDCProvider:
        """A provider from its discovery document.

        Raises:
            OAuthTokenError: The document can't be read, or names another
                issuer (OpenID Connect Discovery §4.3).
        """
        url = f"{issuer.rstrip('/')}/.well-known/openid-configuration"
        document = await _fetch_json(http_client, url)
        try:
            if document["issuer"] != issuer:
                msg = f"Discovery at {url} names issuer {document['issuer']!r}"
                raise OAuthTokenError(msg)
            config = OAuthProviderConfig(
                provider_id=provider_id,
                display_name=display_name,
                client_id=client_id,
                client_secret=client_secret,
                authorization_endpoint=document["authorization_endpoint"],
                token_endpoint=document["token_endpoint"],
                userinfo_endpoint=document.get("userinfo_endpoint"),
                scopes=["openid", *(s for s in scopes if s != "openid")],
            )
            return cls(
                config=config,
                http_client=http_client,
                issuer=issuer,
                jwks_uri=document["jwks_uri"],
                trust_email=trust_email,
            )
        except (KeyError, TypeError) as e:
            msg = f"Discovery at {url}: missing {e}"
            raise OAuthTokenError(msg) from e

    def get_authorization_url(
        self,
        redirect_uri: str,
        state: str,
        code_challenge: str | None = None,
    ) -> str:
        """The base URL, with this flow's nonce."""
        url = super().get_authorization_url(redirect_uri, state, code_challenge)
        return f"{url}&{urllib.parse.urlencode({'nonce': nonce_for(state)})}"

    async def user_info(self, tokens: OAuthTokens, *, state: str) -> OAuthUserInfo:
        """The claims of the verified ID token, with UserInfo's.

        Raises:
            OAuthTokenError: No ID token, or one that fails verification.
            OAuthStateError: The ID token is for another flow (nonce).
            OAuthUserInfoError: UserInfo names another subject.
        """
        if not tokens.id_token:
            msg = f"{self.config.provider_id} returned no ID token"
            raise OAuthTokenError(msg)
        claims = await self.verified_claims(tokens.id_token)
        if claims.get("nonce") != nonce_for(state):
            msg = "The ID token was issued for another sign-in"
            raise OAuthStateError(msg)
        if self.config.userinfo_endpoint:
            extra = await self._userinfo_claims(
                self.config.userinfo_endpoint, tokens.access_token
            )
            # OpenID Connect Core §5.3.2: else it may be someone else's.
            if extra.get("sub") != claims["sub"]:
                msg = "UserInfo and the ID token name different subjects"
                raise OAuthUserInfoError(msg)
            claims = {**extra, **claims}
        return self._parse_user_info(claims)

    async def verified_claims(self, token: str) -> dict[str, typing.Any]:
        """The claims of a JWT this provider signed for this client.

        Raises:
            OAuthTokenError: Bad signature, algorithm, issuer, audience or
                times.
        """
        try:
            key = await self._key_for(jwt.get_unverified_header(token).get("kid"))
            claims: dict[str, typing.Any] = jwt.decode(
                token,
                key,
                algorithms=list(SIGNING_ALGORITHMS),
                audience=self.config.client_id,
                issuer=self.issuer,
                leeway=CLOCK_LEEWAY_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as e:
            msg = f"Token refused: {e}"
            raise OAuthTokenError(msg) from e
        # OpenID Connect Core §3.1.3.7: with several audiences, the token
        # must say it was issued to this client.
        audiences = claims["aud"]
        several = isinstance(audiences, list) and len(audiences) > 1
        if several and claims.get("azp") != self.config.client_id:
            msg = "Token refused: issued to another party (azp)"
            raise OAuthTokenError(msg)
        return claims

    async def _key_for(self, kid: str | None) -> jwt.PyJWK:
        """The signing key named `kid`, fetching the keys again once if unknown."""
        if self._keys is None or _find(self._keys, kid) is None:
            self._keys = jwt.PyJWKSet.from_dict(
                await _fetch_json(self._http(), self.jwks_uri)
            )
        key = _find(self._keys, kid)
        if key is None:
            msg = f"No signing key {kid!r} at {self.jwks_uri}"
            raise jwt.InvalidKeyError(msg)
        return key

    async def _userinfo_claims(
        self, url: str, access_token: str
    ) -> dict[str, typing.Any]:
        """UserInfo's claims, from JSON or from a JWT signed by the provider."""
        try:
            response = await self._http().get(
                url,
                headers={"Authorization": f"Bearer {access_token}"},
            )
        except _transport_errors() as e:
            msg = f"User info request failed: {e}"
            raise OAuthUserInfoError(msg) from e
        if response.status_code != 200:
            msg = f"User info request failed: {response.status_code}"
            raise OAuthUserInfoError(msg)
        if response.headers.get("content-type", "").startswith("application/jwt"):
            return await self.verified_claims(response.text)
        try:
            data = response.json()
        except ValueError as e:
            msg = f"User info request failed: bad response ({e})"
            raise OAuthUserInfoError(msg) from e
        if not isinstance(data, dict):
            msg = "User info request failed: not a JSON object"
            raise OAuthUserInfoError(msg)
        return data

    def _parse_user_info(self, data: dict[str, typing.Any]) -> OAuthUserInfo:
        """The verified claims, kept whole in `raw_data` for the host."""
        email_verified = data.get("email_verified")
        if email_verified is None:
            email_verified = self.trust_email
        return OAuthUserInfo(
            provider_id=self.config.provider_id,
            provider_user_id=data["sub"],
            email=data.get("email"),
            email_verified=email_verified is True,
            display_name=data.get("name"),
            avatar_url=data.get("picture"),
            raw_data=data,
        )


def _find(keys: jwt.PyJWKSet, kid: str | None) -> jwt.PyJWK | None:
    """The key named `kid`; with no `kid`, the only signing key, if one."""
    signing = [k for k in keys.keys if k.public_key_use in (None, "sig")]
    if kid is None:
        return signing[0] if len(signing) == 1 else None
    return next((k for k in signing if k.key_id == kid), None)


async def _fetch_json(http_client: typing.Any, url: str) -> typing.Any:
    """GET a provider's public document; OAuthTokenError if it can't be read."""
    errors: tuple[type[Exception], ...] = (*_transport_errors(), ValueError)
    try:
        response = await http_client.get(url, headers={"Accept": "application/json"})
        response.raise_for_status()
        return response.json()
    except errors as e:
        msg = f"Can't read {url}: {e}"
        raise OAuthTokenError(msg) from e


__all__ = ["SIGNING_ALGORITHMS", "OIDCProvider", "nonce_for"]
