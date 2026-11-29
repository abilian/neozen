"""Middleware for NeoZen Litestar extension."""

from __future__ import annotations

import typing

from litestar.enums import ScopeType
from litestar.types import ASGIApp, Receive, Scope, Send
from litestar.types.asgi_types import HeaderScope

from neozen.core.api_tokens import ApiTokenError

from .rate_limit import record_sign_in

if typing.TYPE_CHECKING:
    from neozen.core.api_tokens import ApiTokenModel, ApiTokenValidator

    from .config import NeoZenConfig


class NeoZenMiddleware:
    """Middleware for NeoZen session validation.

    This middleware validates the session token on each request (see
    `session_token`) and stores the session and user information in
    connection state.

    A bearer is a personal API token when it has the tokens' prefix, or,
    without one, when it is no session: tokens stored without a prefix are
    found too. A bearer is read when the cookie gives no session, and one
    with the tokens' prefix always, so that a stale cookie hides neither.

    State set on scope["state"]:
        - neozen_config: The NeoZenConfig instance
        - neozen_session: The validated session (or None)
        - neozen_token: The validated API token (or None), apart from the
          session: only `api_token_required` reads it
        - neozen_user: The authenticated user (lazy loaded, or None)
        - neozen_user_loaded: Whether the user has been loaded
    """

    def __init__(self, app: ASGIApp, config: NeoZenConfig) -> None:
        """Initialize the middleware.

        Args:
            app: The ASGI application
            config: NeoZen configuration
        """
        self.app = app
        self.config = config

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Process the request and validate session.

        Args:
            scope: ASGI scope
            receive: ASGI receive callable
            send: ASGI send callable
        """
        if scope["type"] != ScopeType.HTTP:
            await self.app(scope, receive, send)
            return

        # Initialize state
        state = scope.setdefault("state", {})
        state["neozen_config"] = self.config
        state["neozen_session"] = None
        state["neozen_token"] = None
        state["neozen_user"] = None
        state["neozen_user_loaded"] = False

        # Skip authentication for excluded paths
        if scope.get("path", "") not in self.config.exclude_paths:
            await self._authenticate(scope, state)

        try:
            await self.app(scope, receive, send)
        finally:
            # Once the handler has said how a guarded sign-in went
            await record_sign_in(scope["state"])

    async def _authenticate(self, scope: Scope, state: dict[str, typing.Any]) -> None:
        """Put the request's session and API token in `state`."""
        cookie = _cookie(scope, self.config.cookie_name)
        bearer = bearer_token(scope)
        session = await self.config.get_session(cookie) if cookie else None
        tokens = self.config.api_tokens
        if bearer and tokens is not None and bearer.startswith(tokens.prefix):
            state["neozen_token"] = await _api_token(tokens, bearer)
        elif bearer and session is None:
            session = await self.config.get_session(bearer)
            if session is None and tokens is not None:
                state["neozen_token"] = await _api_token(tokens, bearer)
        state["neozen_session"] = session


async def _api_token(tokens: ApiTokenValidator, secret: str) -> ApiTokenModel | None:
    try:
        return await tokens.validate(secret)
    except ApiTokenError:
        return None


def _cookie(scope: HeaderScope, cookie_name: str) -> str | None:
    for name, value in scope.get("headers", []):
        if name == b"cookie":
            for part in value.decode("latin-1").split(";"):
                key, sep, val = part.strip().partition("=")
                if sep and key.strip() == cookie_name and val.strip():
                    return val.strip()
    return None


def bearer_token(scope: HeaderScope) -> str | None:
    """The request's ``Authorization: Bearer`` credentials (RFC 6750 §2.1).

    A header with another scheme, or no token, gives None.
    """
    for name, value in scope.get("headers", []):
        if name == b"authorization":
            scheme, _, credentials = value.decode("latin-1").strip().partition(" ")
            if scheme.lower() == "bearer" and credentials.strip():
                return credentials.strip()
    return None


def session_token(scope: HeaderScope, cookie_name: str) -> str | None:
    """The request's session token: the session cookie, else a bearer token.

    API clients send the token they got at sign-in as
    ``Authorization: Bearer <token>`` (RFC 6750 §2.1). The cookie wins
    when both are present. A header with another scheme, or no token,
    gives None.
    """
    return _cookie(scope, cookie_name) or bearer_token(scope)


__all__ = ["NeoZenMiddleware", "bearer_token", "session_token"]
