"""What NeoZen reads of OAuth storage models: protocols."""

from __future__ import annotations

import json
import typing
from datetime import datetime

from neozen.core.oauth.types import CodeChallengeMethod


class OAuthClientModel(typing.Protocol):
    """What NeoZen reads of an OAuth client.

    Read-only, so a storage model whose columns are typed otherwise
    (SQLAlchemy's ``Mapped``) still matches. `OAuthClientMethods` gives a
    model the methods from its fields.

    Attributes:
        client_id: Unique identifier for the client.
        client_name: Human-readable name for the client.
        client_secret_hash: Hashed client secret (None for public clients).
        client_type: "public" or "confidential".
        redirect_uris: JSON array of allowed redirect URIs.
        allowed_scopes: Space-separated list of allowed scopes.
        allowed_grant_types: Space-separated list of allowed grant types.
        token_endpoint_auth_method: Authentication method for token endpoint.
        is_active: Whether the client is active.
        created_at: When the client was created.
        updated_at: When the client was last updated.
        require_pkce: False lets a confidential client start the code flow
            without PKCE, for relying parties that send none; a public
            client always needs it.
        backchannel_logout_uri: Where the client receives logout tokens
            (OIDC Back-Channel Logout 1.0), None for a client that takes none.
    """

    @property
    def client_id(self) -> str: ...

    @property
    def client_name(self) -> str: ...

    @property
    def client_secret_hash(self) -> str | None: ...

    @property
    def client_type(self) -> str: ...

    @property
    def redirect_uris(self) -> str: ...

    @property
    def allowed_scopes(self) -> str: ...

    @property
    def allowed_grant_types(self) -> str: ...

    @property
    def token_endpoint_auth_method(self) -> str: ...

    @property
    def is_active(self) -> bool: ...

    @property
    def created_at(self) -> datetime: ...

    @property
    def updated_at(self) -> datetime | None: ...

    @property
    def require_pkce(self) -> bool: ...

    @property
    def backchannel_logout_uri(self) -> str | None: ...

    def get_redirect_uris(self) -> list[str]: ...

    def is_redirect_uri_allowed(self, uri: str) -> bool: ...

    def is_scope_allowed(self, scope: str) -> bool: ...

    def is_grant_type_allowed(self, grant_type: str) -> bool: ...

    def is_public_client(self) -> bool: ...

    def is_confidential_client(self) -> bool: ...


class _ClientFields(typing.Protocol):
    """The fields `OAuthClientMethods` reads."""

    @property
    def client_type(self) -> str: ...

    @property
    def redirect_uris(self) -> str: ...

    @property
    def allowed_scopes(self) -> str: ...

    @property
    def allowed_grant_types(self) -> str: ...


class OAuthClientMethods:
    """`OAuthClientModel`'s methods, from its fields: a mixin for models."""

    def get_redirect_uris(self: _ClientFields) -> list[str]:
        """Parse and return the list of allowed redirect URIs."""
        if not self.redirect_uris:
            return []
        # Invalid JSON is a corrupt record: an error, not "no URI allowed".
        return json.loads(self.redirect_uris)

    def is_redirect_uri_allowed(self: _ClientFields, uri: str) -> bool:
        """Check if a redirect URI is allowed for this client."""
        return uri in OAuthClientMethods.get_redirect_uris(self)

    def is_scope_allowed(self: _ClientFields, scope: str) -> bool:
        """Check if every scope in a space-separated list is allowed."""
        return set(scope.split()) <= set(self.allowed_scopes.split())

    def is_grant_type_allowed(self: _ClientFields, grant_type: str) -> bool:
        """Check if a grant type is allowed for this client."""
        return grant_type in self.allowed_grant_types.split()

    def is_public_client(self: _ClientFields) -> bool:
        """Check if this is a public client (no secret)."""
        return self.client_type == "public"

    def is_confidential_client(self: _ClientFields) -> bool:
        """Check if this is a confidential client (has secret)."""
        return self.client_type == "confidential"


class OAuthGrantModel(typing.Protocol):
    """What NeoZen reads of OAuth grant implementations.

    Read-only, so a storage model whose columns are typed otherwise
    (SQLAlchemy's ``Mapped``) still matches.
    """

    @property
    def client_id(self) -> str: ...

    @property
    def subject_id(self) -> typing.Any: ...

    @property
    def granted_at(self) -> datetime: ...

    @property
    def scope(self) -> str: ...


class OAuthAuthorizationCodeModel(typing.Protocol):
    """What NeoZen reads of OAuth authorization code implementations.

    Read-only, so a storage model whose columns are typed otherwise
    (SQLAlchemy's ``Mapped``) still matches.
    """

    @property
    def code(self) -> str: ...

    @property
    def client_id(self) -> str: ...

    @property
    def subject_id(self) -> typing.Any: ...

    @property
    def expires_at(self) -> datetime: ...

    @property
    def response_type(self) -> str: ...

    @property
    def redirect_uri(self) -> str | None: ...

    @property
    def scope(self) -> str: ...

    # None only for a client exempt from PKCE (`require_pkce` false).
    @property
    def code_challenge(self) -> str | None: ...

    @property
    def code_challenge_method(self) -> CodeChallengeMethod | None: ...

    # OIDC: echoed in the ID token
    @property
    def nonce(self) -> str | None: ...

    # OIDC: when the subject signed in, if the application said; the ID
    # token's auth_time.
    @property
    def auth_time(self) -> datetime | None: ...

    # Set by the exchange; the row stays so a replay can be recognized.
    @property
    def used_at(self) -> datetime | None: ...


class OAuthAccessTokenModel(typing.Protocol):
    """What NeoZen reads of OAuth access token implementations.

    Access tokens are short-lived tokens used to access protected resources.
    They should be stored with their hash, not the plaintext token.

    Attributes:
        token_hash: HMAC-SHA256 hash of the token (for lookup).
        client_id: The OAuth client that requested the token.
        subject_id: The subject (user) who authorized the token.
        scope: Space-separated list of granted scopes.
        expires_at: When the token expires.
        created_at: When the token was created.
        revoked_at: When the token was revoked (None if active).

    Read-only, so a storage model whose columns are typed otherwise
    (SQLAlchemy's ``Mapped``) still matches.
    """

    @property
    def token_hash(self) -> str: ...

    @property
    def client_id(self) -> str: ...

    @property
    def subject_id(self) -> typing.Any: ...

    @property
    def scope(self) -> str: ...

    @property
    def expires_at(self) -> datetime: ...

    @property
    def created_at(self) -> datetime: ...

    @property
    def revoked_at(self) -> datetime | None: ...


class OAuthRefreshTokenModel(typing.Protocol):
    """What NeoZen reads of OAuth refresh token implementations.

    Refresh tokens are long-lived tokens used to obtain new access tokens.
    They should be stored with their hash, not the plaintext token.

    Attributes:
        token_hash: HMAC-SHA256 hash of the token (for lookup).
        client_id: The OAuth client that requested the token.
        subject_id: The subject (user) who authorized the token.
        scope: Space-separated list of granted scopes.
        expires_at: When the token expires (None for non-expiring).
        created_at: When the token was created.
        revoked_at: When the token was revoked (None if active).
        access_token_hash: Hash of the associated access token (optional).

    Read-only, so a storage model whose columns are typed otherwise
    (SQLAlchemy's ``Mapped``) still matches.
    """

    @property
    def token_hash(self) -> str: ...

    @property
    def client_id(self) -> str: ...

    @property
    def subject_id(self) -> typing.Any: ...

    @property
    def scope(self) -> str: ...

    @property
    def expires_at(self) -> datetime | None: ...

    @property
    def created_at(self) -> datetime: ...

    @property
    def revoked_at(self) -> datetime | None: ...

    @property
    def access_token_hash(self) -> str | None: ...


__all__ = [
    "OAuthAccessTokenModel",
    "OAuthAuthorizationCodeModel",
    "OAuthClientMethods",
    "OAuthClientModel",
    "OAuthGrantModel",
    "OAuthRefreshTokenModel",
]
