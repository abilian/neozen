"""Middleware for NeoZen Litestar extension."""

from __future__ import annotations

import typing

from litestar.enums import ScopeType
from litestar.types import ASGIApp, Receive, Scope, Send
from litestar.types.asgi_types import HeaderScope

from .rate_limit import record_sign_in

if typing.TYPE_CHECKING:
    from .config import NeoZenConfig


class NeoZenMiddleware:
    """Middleware for NeoZen session validation.

    This middleware validates the session token on each request (see
    `session_token`) and stores the session and user information in
    connection state.

    State set on scope["state"]:
        - neozen_config: The NeoZenConfig instance
        - neozen_session: The validated session (or None)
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
        state["neozen_user"] = None
        state["neozen_user_loaded"] = False

        # Skip authentication for excluded paths
        path = scope.get("path", "")
        if path not in self.config.exclude_paths and (
            token := session_token(scope, self.config.cookie_name)
        ):
            state["neozen_session"] = await self.config.get_session(token)

        try:
            await self.app(scope, receive, send)
        finally:
            # Once the handler has said how a guarded sign-in went
            await record_sign_in(scope["state"])


def session_token(scope: HeaderScope, cookie_name: str) -> str | None:
    """The request's session token: the session cookie, else a bearer token.

    API clients send the token they got at sign-in as
    ``Authorization: Bearer <token>`` (RFC 6750 §2.1). The cookie wins
    when both are present. A header with another scheme, or no token,
    gives None.
    """
    bearer = None
    for name, value in scope.get("headers", []):
        if name == b"cookie":
            for part in value.decode("latin-1").split(";"):
                key, sep, val = part.strip().partition("=")
                if sep and key.strip() == cookie_name and val.strip():
                    return val.strip()
        elif name == b"authorization":
            scheme, _, credentials = value.decode("latin-1").strip().partition(" ")
            if scheme.lower() == "bearer" and credentials.strip():
                bearer = credentials.strip()
    return bearer


__all__ = ["NeoZenMiddleware", "session_token"]
