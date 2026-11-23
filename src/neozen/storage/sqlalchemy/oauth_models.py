"""SQLAlchemy OAuth models for NeoZen."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String, Text, true
from sqlalchemy.orm import Mapped, mapped_column

from neozen.core.oauth.models import OAuthClientMethods
from neozen.core.oauth.types import CodeChallengeMethod
from neozen.storage.sqlalchemy.base import Base


class OAuthClient(OAuthClientMethods, Base):
    """SQLAlchemy model for OAuth clients.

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
    """

    __tablename__ = "oauth_clients"

    client_id: Mapped[str] = mapped_column(String(64), primary_key=True, nullable=False)
    client_name: Mapped[str] = mapped_column(String(128), nullable=False)
    client_secret_hash: Mapped[str | None] = mapped_column(String(256), nullable=True)
    client_type: Mapped[str] = mapped_column(
        String(20), default="confidential", nullable=False
    )
    redirect_uris: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    allowed_scopes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    allowed_grant_types: Mapped[str] = mapped_column(
        Text, default="authorization_code refresh_token", nullable=False
    )
    token_endpoint_auth_method: Mapped[str] = mapped_column(
        String(50), default="client_secret_basic", nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    require_pkce: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default=true(), nullable=False
    )
    backchannel_logout_uri: Mapped[str | None] = mapped_column(Text, nullable=True)


class OAuthGrant(Base):
    """SQLAlchemy model for OAuth grants."""

    __tablename__ = "oauth_grants"

    client_id: Mapped[str] = mapped_column(
        ForeignKey("oauth_clients.client_id"),
        nullable=False,
        primary_key=True,
    )
    subject_id: Mapped[str] = mapped_column(
        String(128), nullable=False, primary_key=True
    )
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    scope: Mapped[str] = mapped_column(Text(), nullable=False)


class OAuthAuthorizationCode(Base):
    """SQLAlchemy model for OAuth authorization codes."""

    __tablename__ = "oauth_authorization_codes"

    code: Mapped[str] = mapped_column(String(64), primary_key=True, nullable=False)
    client_id: Mapped[str] = mapped_column(
        ForeignKey("oauth_clients.client_id"), nullable=False
    )
    subject_id: Mapped[str] = mapped_column(String(128), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    response_type: Mapped[str] = mapped_column(String(128), nullable=False)
    redirect_uri: Mapped[str | None] = mapped_column(Text(), nullable=True)
    scope: Mapped[str] = mapped_column(Text(), nullable=False)
    code_challenge: Mapped[str | None] = mapped_column(String(128), nullable=True)
    code_challenge_method: Mapped[CodeChallengeMethod | None] = mapped_column(
        String(128), nullable=True
    )
    nonce: Mapped[str | None] = mapped_column(Text(), nullable=True)
    auth_time: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )


class OAuthAccessToken(Base):
    """SQLAlchemy model for OAuth access tokens."""

    __tablename__ = "oauth_access_tokens"
    # Revoking a subject's tokens for a client (a replayed code, a reused
    # refresh token) and deleting a client filter on these.
    __table_args__ = (
        Index("ix_oauth_access_tokens_client_subject", "client_id", "subject_id"),
    )

    token_hash: Mapped[str] = mapped_column(
        String(64), primary_key=True, nullable=False
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("oauth_clients.client_id"), nullable=False
    )
    subject_id: Mapped[str] = mapped_column(String(128), nullable=False)
    scope: Mapped[str] = mapped_column(Text(), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class OAuthRefreshToken(Base):
    """SQLAlchemy model for OAuth refresh tokens."""

    __tablename__ = "oauth_refresh_tokens"
    # Revoking a subject's tokens for a client (a replayed code, a reused
    # refresh token) and deleting a client filter on these.
    __table_args__ = (
        Index("ix_oauth_refresh_tokens_client_subject", "client_id", "subject_id"),
    )

    token_hash: Mapped[str] = mapped_column(
        String(64), primary_key=True, nullable=False
    )
    client_id: Mapped[str] = mapped_column(
        ForeignKey("oauth_clients.client_id"), nullable=False
    )
    subject_id: Mapped[str] = mapped_column(String(128), nullable=False)
    scope: Mapped[str] = mapped_column(Text(), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    access_token_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)


__all__ = [
    "OAuthAccessToken",
    "OAuthAuthorizationCode",
    "OAuthClient",
    "OAuthGrant",
    "OAuthRefreshToken",
]
