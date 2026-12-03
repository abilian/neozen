"""Personal API tokens: issued, validated, listed and revoked."""

from __future__ import annotations

import hashlib
import typing
from collections.abc import Collection
from datetime import UTC, datetime, timedelta

from neozen.core.api_tokens.models import ApiTokenModel, BoundApiTokenModel
from neozen.core.audit.types import (
    AuditActions,
    AuditLogEntry,
    AuditOutcome,
    AuditRecorder,
)
from neozen.core.authz.decision import TokenGrant
from neozen.core.authz.models import Scope, ScopeType
from neozen.core.crypto import generate_token
from neozen.core.organizations.models import Actor, subject_of
from neozen.core.repository import ClaimingRepositoryProtocol, DoesNotExist
from neozen.core.utils import ensure_utc, generate_id

# `last_used_at` is written once a minute at most: a script calling in a
# loop doesn't rewrite the row at each call.
LAST_USED_PRECISION = timedelta(minutes=1)
MAX_NAME_LENGTH = 128
# The random characters after the prefix that a listing shows.
HINT_LENGTH = 6
_EVENT = "api_token"


class ApiTokenError(Exception):
    """A token that opens nothing."""


class ApiTokenNotFoundError(ApiTokenError):
    """No token has this secret, or this id."""

    def __init__(self) -> None:
        super().__init__("API token not found or invalid.")


class ApiTokenExpiredError(ApiTokenError):
    """The token's expiry has passed."""

    def __init__(self) -> None:
        super().__init__("API token has expired.")


class ApiTokenRevokedError(ApiTokenError):
    """The token was revoked."""

    def __init__(self) -> None:
        super().__init__("API token has been revoked.")


def hash_api_token(secret: str) -> str:
    """Hex of the SHA-256 of the whole secret, without a key.

    A token has 220 bits of randomness or more, so a key adds nothing
    against someone who reads the table, and would end every token when
    it changes. Tokens hashed so by an application move as they are.
    """
    return hashlib.sha256(secret.encode()).hexdigest()


def check_api_token_prefix(prefix: str, *, session_prefix: str | None = None) -> None:
    """Refuse a prefix by which a token's owner can't be told.

    Raises:
        ValueError: An empty prefix: a secret scanner tells whose a leaked
            token is by it. Or one that begins the sessions' prefix, or
            begins with it: a bearer would be either.
    """
    if not prefix:
        msg = "API tokens need a prefix of the host's, such as 'a24_'"
        raise ValueError(msg)
    if session_prefix is not None and (
        prefix.startswith(session_prefix) or session_prefix.startswith(prefix)
    ):
        msg = (
            f"The API tokens' prefix {prefix!r} and the sessions' "
            f"{session_prefix!r} overlap: a bearer would be either"
        )
        raise ValueError(msg)


def token_scopes(token: ApiTokenModel) -> frozenset[str]:
    """The scopes a token was issued with."""
    return frozenset(token.scopes.split())


def token_bound(token: ApiTokenModel) -> Scope | None:
    """The organization or resource a token is bound to, if any."""
    if not isinstance(token, BoundApiTokenModel) or token.scope_type is None:
        return None
    return Scope(ScopeType(token.scope_type), token.scope_id or "", token.resource_type)


def token_grant(token: ApiTokenModel) -> TokenGrant:
    """What the token may be used for, for `decide` and the guards: its
    scopes shaped as permissions, within the place it is bound to."""
    return TokenGrant(token_scopes(token), token_bound(token))


class ApiTokenService[T: ApiTokenModel]:
    """A person's tokens, for programs that call an API in their name.

    A token is the host's prefix, then `generate_token`'s random characters
    and checksum. It may do what its holder may, within its scopes, which
    are the application's own names: NeoZen gives them no other meaning.
    Issuing and revoking are written to the audit log.
    """

    def __init__(
        self, storage: ClaimingRepositoryProtocol[T], *, audit: AuditRecorder
    ) -> None:
        """Tokens kept in `storage`; issuing and revoking recorded in `audit`."""
        self.storage = storage
        self.audit = audit

    async def issue(
        self,
        subject_id: typing.Any,
        name: str,
        *,
        prefix: str,
        expires_at: datetime | None,
        actor_id: Actor,
        scopes: Collection[str] = (),
        bound: Scope | None = None,
    ) -> tuple[T, str]:
        """A new token of `subject_id`'s, and its secret, to show once.

        The secret begins with `prefix`, the host's. `expires_at` has no
        default, so that the caller chooses: None is a token that never
        expires. `actor_id` is who issues it, for the audit log. A scope
        shaped as a permission (``issue:write``) is one, for
        `permissions_required(..., tokens=True)` and `decide`. `bound`
        limits the token to an organization or a resource
        (`TokenGrant`).

        Raises:
            ValueError: An empty prefix (`check_api_token_prefix`), an empty
                or long name, a scope that is empty or has a space, or an
                expiry already past.
            TypeError: `bound` with a token model that can't keep it
                (`BoundApiTokenModel`)
        """
        check_api_token_prefix(prefix)
        now = datetime.now(UTC)
        if not name.strip() or len(name) > MAX_NAME_LENGTH:
            msg = f"A token's name has 1 to {MAX_NAME_LENGTH} characters"
            raise ValueError(msg)
        if any(not scope or scope.split() != [scope] for scope in scopes):
            msg = f"A scope is a name without spaces: {sorted(scopes)}"
            raise ValueError(msg)
        if expires_at is not None and ensure_utc(expires_at) <= now:
            msg = f"The expiry is past: {expires_at.isoformat()}"
            raise ValueError(msg)
        place: dict[str, str | None] = {}
        if bound is not None:
            if not hasattr(self.storage.model_type, "scope_type"):
                msg = "This token model keeps no scope (BoundApiTokenModel)"
                raise TypeError(msg)
            place = {
                "scope_type": bound.type.value,
                "scope_id": bound.id,
                "resource_type": bound.resource_type,
            }

        secret = generate_token(prefix=prefix)
        token = await self.storage.create(
            id=generate_id(),
            subject_id=subject_id,
            name=name,
            token_hash=hash_api_token(secret),
            hint=secret[: len(prefix) + HINT_LENGTH],
            scopes=" ".join(sorted(set(scopes))),
            created_at=now,
            expires_at=expires_at,
            last_used_at=None,
            revoked_at=None,
            **place,
        )
        await self._record(
            AuditActions.API_TOKEN_ISSUE,
            token,
            actor_id,
            name=name,
            scopes=sorted(token_scopes(token)),
            expires_at=None if expires_at is None else expires_at.isoformat(),
            **place,
        )
        return token, secret

    async def validate(self, secret: str) -> T:
        """The token whose secret this is, if it opens anything.

        Its `last_used_at` is written, once a minute at most, with the
        caller's transaction.

        Raises:
            ApiTokenNotFoundError: No token has this secret.
            ApiTokenRevokedError: It was revoked.
            ApiTokenExpiredError: Its expiry has passed.
        """
        try:
            token = await self.storage.get_one_by(token_hash=hash_api_token(secret))
        except DoesNotExist as e:
            raise ApiTokenNotFoundError from e
        if token.revoked_at is not None:
            raise ApiTokenRevokedError
        now = datetime.now(UTC)
        if token.expires_at is not None and ensure_utc(token.expires_at) <= now:
            raise ApiTokenExpiredError
        if (
            token.last_used_at is None
            or now - ensure_utc(token.last_used_at) >= LAST_USED_PRECISION
        ):
            await self.storage.update_obj(token, last_used_at=now)
        return token

    async def list_tokens(self, subject_id: typing.Any = None) -> list[T]:
        """The tokens that still work: `subject_id`'s, or everybody's."""
        filters = {} if subject_id is None else {"subject_id": subject_id}
        now = datetime.now(UTC)
        return [
            token
            for token in await self.storage.get_many_by(revoked_at=None, **filters)
            if token.expires_at is None or ensure_utc(token.expires_at) > now
        ]

    async def revoke(self, token_id: str, *, actor_id: Actor) -> None:
        """Revoke a token; one revoked already stays as it was.

        Raises:
            ApiTokenNotFoundError: No token has this id.
        """
        try:
            token = await self.storage.get_one_by(id=token_id)
        except DoesNotExist as e:
            raise ApiTokenNotFoundError from e
        if token.revoked_at is None:
            await self._revoke(token, actor_id)

    async def revoke_all(self, subject_id: typing.Any, *, actor_id: Actor) -> int:
        """Revoke every token of a subject's; how many were in force."""
        tokens = await self.storage.get_many_by(subject_id=subject_id, revoked_at=None)
        for token in tokens:
            await self._revoke(token, actor_id)
        return len(tokens)

    async def _revoke(self, token: T, actor_id: Actor) -> None:
        # Of two revoking at once, one revokes, and records it.
        if await self.storage.claim(token, "revoked_at", datetime.now(UTC)):
            await self._record(AuditActions.API_TOKEN_REVOKE, token, actor_id)

    async def _record(
        self, action: str, token: T, actor_id: Actor, **details: typing.Any
    ) -> None:
        await self.audit.record(
            AuditLogEntry(
                id=generate_id(),
                timestamp=datetime.now(UTC),
                event_type=_EVENT,
                action=action,
                outcome=AuditOutcome.SUCCESS,
                subject_id=token.subject_id,
                actor_id=subject_of(actor_id),
                resource_type=_EVENT,
                resource_id=token.id,
                details=details,
            )
        )


__all__ = [
    "LAST_USED_PRECISION",
    "ApiTokenError",
    "ApiTokenExpiredError",
    "ApiTokenNotFoundError",
    "ApiTokenRevokedError",
    "ApiTokenService",
    "check_api_token_prefix",
    "hash_api_token",
    "token_bound",
    "token_grant",
    "token_scopes",
]
