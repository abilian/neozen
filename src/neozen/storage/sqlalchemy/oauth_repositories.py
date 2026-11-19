"""Advanced-Alchemy repositories for NeoZen OAuth models."""

from __future__ import annotations

from neozen.storage.sqlalchemy.oauth_models import (
    OAuthAccessToken,
    OAuthAuthorizationCode,
    OAuthClient,
    OAuthGrant,
    OAuthRefreshToken,
)
from neozen.storage.sqlalchemy.repositories import NeoZenRepository


class OAuthClientRepository(NeoZenRepository[OAuthClient]):
    """Repository for OAuthClient model."""

    model_type = OAuthClient
    id_attribute = "client_id"


class OAuthGrantRepository(NeoZenRepository[OAuthGrant]):
    """Repository for OAuthGrant model."""

    model_type = OAuthGrant


class OAuthAuthorizationCodeRepository(NeoZenRepository[OAuthAuthorizationCode]):
    """Repository for OAuthAuthorizationCode model."""

    model_type = OAuthAuthorizationCode
    id_attribute = "code"


class OAuthAccessTokenRepository(NeoZenRepository[OAuthAccessToken]):
    """Repository for OAuthAccessToken model."""

    model_type = OAuthAccessToken
    id_attribute = "token_hash"


class OAuthRefreshTokenRepository(NeoZenRepository[OAuthRefreshToken]):
    """Repository for OAuthRefreshToken model."""

    model_type = OAuthRefreshToken
    id_attribute = "token_hash"


__all__ = [
    "OAuthAccessTokenRepository",
    "OAuthAuthorizationCodeRepository",
    "OAuthClientRepository",
    "OAuthGrantRepository",
    "OAuthRefreshTokenRepository",
]
