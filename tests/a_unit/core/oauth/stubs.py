"""Stub OAuth models shared by the OAuth unit tests."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime

from neozen.core.oauth import (
    CodeChallengeMethod,
)
from neozen.core.oauth.models import OAuthClientMethods


@dataclasses.dataclass
class MockOAuthClient(OAuthClientMethods):
    client_id: str
    allowed_grant_types: str = "authorization_code refresh_token client_credentials"
    allowed_scopes: str = "read write openid profile email"
    client_type: str = "public"
    client_secret_hash: str | None = None
    is_active: bool = True
    require_pkce: bool = True
    backchannel_logout_uri: str | None = None
    client_name: str = "Test client"
    redirect_uris: str = "[]"
    token_endpoint_auth_method: str = "none"
    created_at: datetime = dataclasses.field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime | None = None


@dataclasses.dataclass
class MockOAuthAuthorizationCode:
    code: str
    client_id: str
    subject_id: str
    expires_at: datetime
    response_type: str
    redirect_uri: str | None
    scope: str
    code_challenge: str | None
    code_challenge_method: CodeChallengeMethod | None
    nonce: str | None = None
    auth_time: datetime | None = None
    used_at: datetime | None = None


@dataclasses.dataclass
class MockOAuthAccessToken:
    token_hash: str
    client_id: str
    subject_id: str
    scope: str
    expires_at: datetime
    created_at: datetime
    revoked_at: datetime | None


@dataclasses.dataclass
class MockOAuthRefreshToken:
    token_hash: str
    client_id: str
    subject_id: str
    scope: str
    expires_at: datetime | None
    created_at: datetime
    revoked_at: datetime | None
    access_token_hash: str | None
