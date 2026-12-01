"""OAuth 2.1 client management service for NeoZen.

This module provides services for managing OAuth clients, including:
- Client creation and registration
- Client authentication (Basic auth, POST body)
- Redirect URI validation
- Client secret rotation
- Client deactivation
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from anyio import to_thread

from neozen.core.factors.password import PasswordHasherProtocol, verify_hash
from neozen.core.oauth.exceptions import (
    ClientAuthenticationError,
    ClientInactiveError,
    ClientNotFoundError,
    InvalidGrantTypeError,
    InvalidRedirectUriError,
    InvalidScopeError,
)
from neozen.core.oauth.models import OAuthClientModel
from neozen.core.repository import DoesNotExist, RepositoryProtocol


@dataclass(frozen=True)
class ClientCredentials:
    """Result of client creation with credentials."""

    client_id: str
    client_secret: str | None  # None for public clients


class OAuthClientService[OC: OAuthClientModel]:
    """Service for OAuth client management.

    Handles:
    - Client registration and creation
    - Client authentication
    - Redirect URI validation
    - Secret rotation
    - Client deactivation
    """

    def __init__(
        self,
        client_repository: RepositoryProtocol[OC],
        hasher: PasswordHasherProtocol,
        *,
        client_id_length: int = 32,
        client_secret_length: int = 48,
        grant_repository: RepositoryProtocol[Any] | None = None,
        authorization_code_repository: RepositoryProtocol[Any] | None = None,
        access_token_repository: RepositoryProtocol[Any] | None = None,
        refresh_token_repository: RepositoryProtocol[Any] | None = None,
    ) -> None:
        """Initialize the client service.

        Args:
            client_repository: Repository for OAuth client storage.
            hasher: Password hasher for client secrets.
            client_id_length: Length of generated client IDs in bytes.
            client_secret_length: Length of generated client secrets in bytes.
            grant_repository: Grants, needed by `delete_client` only (as
                are the three token and code repositories below).
            authorization_code_repository: Authorization codes.
            access_token_repository: Access tokens.
            refresh_token_repository: Refresh tokens.
        """
        self.client_repository = client_repository
        self.hasher = hasher
        self._dependent_repositories = {
            "grant_repository": grant_repository,
            "authorization_code_repository": authorization_code_repository,
            # Refresh tokens before access tokens: see `_delete_matching`.
            "refresh_token_repository": refresh_token_repository,
            "access_token_repository": access_token_repository,
        }
        self.client_id_length = client_id_length
        self.client_secret_length = client_secret_length

    def _generate_client_id(self) -> str:
        """Generate a unique client ID."""
        return secrets.token_hex(self.client_id_length)

    def _generate_client_secret(self) -> str:
        """Generate a client secret."""
        return secrets.token_urlsafe(self.client_secret_length)

    async def create_client(
        self,
        client_name: str,
        redirect_uris: list[str],
        *,
        client_type: str = "confidential",
        allowed_scopes: list[str] | None = None,
        allowed_grant_types: list[str] | None = None,
        token_endpoint_auth_method: str = "client_secret_basic",
        require_pkce: bool = True,
        backchannel_logout_uri: str | None = None,
    ) -> tuple[OC, ClientCredentials]:
        """Create a new OAuth client.

        Args:
            client_name: Human-readable name for the client.
            redirect_uris: List of allowed redirect URIs.
            client_type: "public" or "confidential".
            allowed_scopes: The scopes the client may ask for; None, or an
                empty list, allows none.
            allowed_grant_types: List of allowed grant types.
            token_endpoint_auth_method: Auth method for token endpoint.
            backchannel_logout_uri: Where the client receives logout tokens
                (OIDC Back-Channel Logout 1.0), if it takes them.

        Returns:
            Tuple of (client, credentials).
        """
        _check_pkce_exemption(client_type, require_pkce=require_pkce)
        if backchannel_logout_uri is not None:
            _check_backchannel_logout_uri(backchannel_logout_uri)
        client_id = self._generate_client_id()

        # Generate secret for confidential clients
        client_secret: str | None = None
        client_secret_hash: str | None = None
        if client_type == "confidential":
            client_secret = self._generate_client_secret()
            client_secret_hash = await to_thread.run_sync(
                self.hasher.hash, client_secret
            )

        # Default grant types
        if allowed_grant_types is None:
            allowed_grant_types = ["authorization_code", "refresh_token"]

        now = datetime.now(UTC)

        client = await self.client_repository.create(
            client_id=client_id,
            client_name=client_name,
            client_secret_hash=client_secret_hash,
            client_type=client_type,
            redirect_uris=json.dumps(redirect_uris),
            allowed_scopes=" ".join(allowed_scopes) if allowed_scopes else "",
            allowed_grant_types=" ".join(allowed_grant_types),
            token_endpoint_auth_method=token_endpoint_auth_method,
            is_active=True,
            created_at=now,
            updated_at=None,
            require_pkce=require_pkce,
            backchannel_logout_uri=backchannel_logout_uri,
        )

        credentials = ClientCredentials(
            client_id=client_id,
            client_secret=client_secret,
        )

        return client, credentials

    async def get_client(self, client_id: str) -> OC:
        """Get a client by ID.

        Args:
            client_id: The client ID.

        Returns:
            The OAuth client.

        Raises:
            ClientNotFoundError: If client not found.
        """
        try:
            return await self.client_repository.get_one_by(client_id=client_id)
        except DoesNotExist as e:
            raise ClientNotFoundError(client_id) from e

    async def get_active_client(self, client_id: str) -> OC:
        """Get an active client by ID.

        Args:
            client_id: The client ID.

        Returns:
            The OAuth client.

        Raises:
            ClientNotFoundError: If client not found.
            ClientInactiveError: If client is inactive.
        """
        client = await self.get_client(client_id)
        if not client.is_active:
            raise ClientInactiveError(client_id)
        return client

    async def authenticate_client(
        self,
        client_id: str,
        client_secret: str | None,
    ) -> OC:
        """Authenticate a client using client credentials.

        Args:
            client_id: The client ID.
            client_secret: The client secret (None for public clients).

        Returns:
            The authenticated client.

        Raises:
            ClientNotFoundError: If client not found.
            ClientInactiveError: If client is inactive.
            ClientAuthenticationError: If authentication fails.
        """
        client = await self.get_active_client(client_id)

        # Public clients don't need secret authentication
        if client.client_type == "public":
            return client

        # Confidential clients must provide valid secret
        if client_secret is None:
            msg = "Client secret is required."
            raise ClientAuthenticationError(msg)

        if client.client_secret_hash is None:
            msg = "Client has no secret configured."
            raise ClientAuthenticationError(msg)

        is_valid, _ = await verify_hash(
            self.hasher, client_secret, client.client_secret_hash
        )
        if not is_valid:
            msg = "Invalid client secret."
            raise ClientAuthenticationError(msg)

        return client

    def validate_redirect_uri(self, client: OC, redirect_uri: str) -> None:
        """Validate that a redirect URI is allowed for the client.

        Args:
            client: The OAuth client.
            redirect_uri: The redirect URI to validate.

        Raises:
            InvalidRedirectUriError: If redirect URI is not allowed.
        """
        if not client.is_redirect_uri_allowed(redirect_uri):
            raise InvalidRedirectUriError(redirect_uri)

    def validate_scope(self, client: OC, scope: str) -> None:
        """Validate that a scope is allowed for the client.

        Args:
            client: The OAuth client.
            scope: Space-separated scopes to validate.

        Raises:
            InvalidScopeError: If any scope is not allowed.
        """
        if not scope:
            return

        for s in scope.split():
            if not client.is_scope_allowed(s):
                raise InvalidScopeError(s)

    def validate_grant_type(self, client: OC, grant_type: str) -> None:
        """Validate that a grant type is allowed for the client.

        Args:
            client: The OAuth client.
            grant_type: The grant type to validate.

        Raises:
            InvalidGrantTypeError: If grant type is not allowed.
        """
        if not client.is_grant_type_allowed(grant_type):
            raise InvalidGrantTypeError(grant_type)

    async def rotate_secret(self, client_id: str) -> str:
        """Rotate the client secret.

        Args:
            client_id: The client ID.

        Returns:
            The new plain-text secret.

        Raises:
            ClientNotFoundError: If client not found.
            ClientAuthenticationError: If client is public.
        """
        client = await self.get_client(client_id)

        if client.client_type == "public":
            msg = "Cannot rotate secret for public clients."
            raise ClientAuthenticationError(msg)

        new_secret = self._generate_client_secret()
        new_hash = await to_thread.run_sync(self.hasher.hash, new_secret)

        await self.client_repository.update_obj(
            client,
            client_secret_hash=new_hash,
            updated_at=datetime.now(UTC),
        )

        return new_secret

    async def deactivate_client(self, client_id: str) -> OC:
        """Deactivate a client.

        Args:
            client_id: The client ID.

        Returns:
            The deactivated client.

        Raises:
            ClientNotFoundError: If client not found.
        """
        client = await self.get_client(client_id)

        return await self.client_repository.update_obj(
            client,
            is_active=False,
            updated_at=datetime.now(UTC),
        )

    async def delete_client(self, client_id: str) -> None:
        """Delete a client with its grants, authorization codes and tokens.

        Needs the four dependent repositories passed to the constructor.

        Raises:
            ClientNotFoundError: If client not found.
            TypeError: If a dependent repository was not configured
                (nothing is deleted).
        """
        repositories = self._require_dependents("delete_client")
        client = await self.get_client(client_id)
        await _delete_matching(repositories, client_id=client_id)
        await self.client_repository.delete(client)

    async def revoke_grant(self, client_id: str, subject_id: Any) -> None:
        """Withdraw a subject's consent to a client, with its codes and tokens.

        The next authorization request from that client asks for consent
        again. Needs the four dependent repositories, as `delete_client`.

        Raises:
            TypeError: If a dependent repository was not configured.
        """
        repositories = self._require_dependents("revoke_grant")
        await _delete_matching(repositories, client_id=client_id, subject_id=subject_id)

    def _require_dependents(self, method: str) -> list[RepositoryProtocol[Any]]:
        """The grant, code and token repositories, all of them or TypeError."""
        missing = [k for k, v in self._dependent_repositories.items() if v is None]
        if missing:
            msg = (
                f"OAuthClientService.{method} needs {', '.join(missing)}; "
                "pass them to the constructor"
            )
            raise TypeError(msg)
        return [r for r in self._dependent_repositories.values() if r is not None]

    async def activate_client(self, client_id: str) -> OC:
        """Activate a client.

        Args:
            client_id: The client ID.

        Returns:
            The activated client.

        Raises:
            ClientNotFoundError: If client not found.
        """
        client = await self.get_client(client_id)

        return await self.client_repository.update_obj(
            client,
            is_active=True,
            updated_at=datetime.now(UTC),
        )

    async def update_client(
        self,
        client_id: str,
        *,
        client_name: str | None = None,
        redirect_uris: list[str] | None = None,
        allowed_scopes: list[str] | None = None,
        allowed_grant_types: list[str] | None = None,
        require_pkce: bool | None = None,
        backchannel_logout_uri: str | None = None,
    ) -> OC:
        """Update client settings.

        Args:
            client_id: The client ID.
            client_name: New name (if provided).
            redirect_uris: New redirect URIs (if provided).
            allowed_scopes: New allowed scopes (if provided).
            allowed_grant_types: New allowed grant types (if provided).
            backchannel_logout_uri: New back-channel logout URI (if provided);
                an empty string removes it.

        Returns:
            The updated client.

        Raises:
            ClientNotFoundError: If client not found.
        """
        client = await self.get_client(client_id)

        updates: dict[str, str | bool | datetime | None] = {
            "updated_at": datetime.now(UTC)
        }
        if require_pkce is not None:
            _check_pkce_exemption(client.client_type, require_pkce=require_pkce)
            updates["require_pkce"] = require_pkce
        if backchannel_logout_uri is not None:
            if backchannel_logout_uri:
                _check_backchannel_logout_uri(backchannel_logout_uri)
            updates["backchannel_logout_uri"] = backchannel_logout_uri or None

        if client_name is not None:
            updates["client_name"] = client_name
        if redirect_uris is not None:
            updates["redirect_uris"] = json.dumps(redirect_uris)
        if allowed_scopes is not None:
            updates["allowed_scopes"] = " ".join(allowed_scopes)
        if allowed_grant_types is not None:
            updates["allowed_grant_types"] = " ".join(allowed_grant_types)

        return await self.client_repository.update_obj(client, **updates)

    async def list_clients(
        self,
        *,
        active_only: bool = False,
    ) -> list[OC]:
        """List all OAuth clients.

        Args:
            active_only: If True, only return active clients.

        Returns:
            List of OAuth clients.
        """
        if active_only:
            return await self.client_repository.get_many_by(is_active=True)
        return await self.client_repository.get_many_by()


async def _delete_matching(
    repositories: list[RepositoryProtocol[Any]], **filters: Any
) -> None:
    for repository in repositories:
        # Loop: a repository may cap `get_many_by`, and a refresh committing
        # meanwhile adds a token. Deleting the one it rotates waits for it, so
        # the access tokens, taken after, include the one it issued.
        # ponytail: one DELETE per row; add a bulk delete to the
        # repository protocol if a client ever holds that many tokens.
        while batch := await repository.get_many_by(**filters):
            for obj in batch:
                await repository.delete(obj)


__all__ = [
    "ClientCredentials",
    "OAuthClientService",
]


def _check_pkce_exemption(client_type: str, *, require_pkce: bool) -> None:
    """Only a confidential client may skip PKCE: it proves itself with its secret."""
    if not require_pkce and client_type != "confidential":
        msg = "only a confidential client can be exempt from PKCE"
        raise ValueError(msg)


def _check_backchannel_logout_uri(uri: str) -> None:
    """An absolute HTTP(S) URI without a fragment (Back-Channel Logout 1.0 §2.2)."""
    parts = urlsplit(uri)
    if parts.scheme not in {"http", "https"} or not parts.netloc or parts.fragment:
        msg = (
            "backchannel_logout_uri must be an absolute http(s) URI without a "
            f"fragment, got {uri!r}"
        )
        raise ValueError(msg)
