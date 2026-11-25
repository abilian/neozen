"""Logout tokens (OpenID Connect Back-Channel Logout 1.0, Section 2.4)."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from neozen.core.oidc.keys import KeyManager

#: The event a logout token carries (Section 2.4).
BACKCHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"
#: The JWT type a logout token declares (Section 2.4, explicit typing).
LOGOUT_TOKEN_TYPE = "logout+jwt"


class LogoutTokenGenerator:
    """Signs the logout tokens a provider posts to a client's
    ``backchannel_logout_uri`` when a subject's sessions end.

    The token names the subject (`sub`) and no session (`sid`): the client
    ends every session of that subject. It carries no nonce, which a client
    must refuse (Section 2.6).
    """

    def __init__(
        self,
        key_manager: KeyManager,
        issuer: str,
        *,
        lifetime: timedelta = timedelta(minutes=2),
    ) -> None:
        self.key_manager = key_manager
        self.issuer = issuer
        self.lifetime = lifetime

    async def generate(self, subject_id: str, client_id: str) -> str:
        """A signed logout token for ``subject_id``, addressed to ``client_id``."""
        # Lazy import: pyjwt is an optional extra
        import jwt  # ruff: ignore[import-outside-top-level]

        signing_key = await self.key_manager.get_active_signing_key()
        now = datetime.now(UTC)
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": subject_id,
            "aud": client_id,
            "iat": int(now.timestamp()),
            "exp": int((now + self.lifetime).timestamp()),
            "jti": secrets.token_urlsafe(16),
            "events": {BACKCHANNEL_LOGOUT_EVENT: {}},
        }
        return jwt.encode(
            claims,
            signing_key.private_pem,
            algorithm=signing_key.alg,
            headers={"kid": signing_key.kid, "typ": LOGOUT_TOKEN_TYPE},
        )


__all__ = [
    "BACKCHANNEL_LOGOUT_EVENT",
    "LOGOUT_TOKEN_TYPE",
    "LogoutTokenGenerator",
]
