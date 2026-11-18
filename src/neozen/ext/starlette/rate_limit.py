"""Rate limiting for NeoZen Starlette extension.

Provides rate limiting middleware for protecting endpoints
against brute force attacks.
"""

from __future__ import annotations

import typing

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from neozen.core.security import RateLimiter
from neozen.web.rate_limit import SignInAttempt, rate_limit_headers, too_many_requests

if typing.TYPE_CHECKING:
    from starlette.types import ASGIApp


def get_client_ip(request: Request) -> str:
    """Return the client IP address of a Starlette request.

    Forwarded headers (``X-Forwarded-For``, ``X-Real-IP``) are ignored:
    any client can set them, which would let it pick a fresh address for
    each request and dodge rate limits and lockout. Behind a reverse proxy,
    let the server rewrite the peer address for trusted proxies only
    (uvicorn ``--proxy-headers --forwarded-allow-ips``, Werkzeug ``ProxyFix``).
    """
    return request.client.host if request.client else "unknown"


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Starlette middleware for rate limiting.

    Applies rate limiting to requests matching configured paths.

    Example:
        from starlette.applications import Starlette
        from starlette.middleware import Middleware
        from neozen.ext.starlette.rate_limit import RateLimitMiddleware

        app = Starlette(
            middleware=[
                Middleware(
                    RateLimitMiddleware,
                    limiter=limiter,
                    paths=["/login", "/register"],
                ),
            ],
        )
    """

    def __init__(
        self,
        app: ASGIApp,
        limiter: RateLimiter,
        paths: list[str] | None = None,
        action: str = "request",
        exclude_paths: list[str] | None = None,
    ) -> None:
        """Initialize middleware.

        Args:
            app: ASGI application.
            limiter: RateLimiter instance.
            paths: Paths to rate limit. If None, limits all paths (except excluded).
            action: Action name for rate limit key.
            exclude_paths: Paths to exclude from rate limiting.
        """
        super().__init__(app)
        self.limiter = limiter
        self.paths = set(paths) if paths else None
        self.action = action
        self.exclude_paths = set(exclude_paths or [])

    def _should_rate_limit(self, path: str) -> bool:
        """Check if path should be rate limited."""
        if path in self.exclude_paths:
            return False
        if self.paths is None:
            return True
        return path in self.paths

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        """Process request with rate limiting.

        Args:
            request: Incoming request.
            call_next: Next middleware/handler.

        Returns:
            Response.
        """
        # Check if path should be rate limited
        if not self._should_rate_limit(request.url.path):
            return await call_next(request)

        # Get client IP
        ip_address = get_client_ip(request)

        # Get subject ID if available
        subject_id = None
        if hasattr(request.state, "neozen_session") and request.state.neozen_session:
            subject_id = request.state.neozen_session.subject_id

        # Create rate limit key
        key = self.limiter.make_key(
            ip_address=ip_address,
            subject_id=subject_id,
            action=self.action,
        )

        # Check rate limit
        result = await self.limiter.check(key, increment=True)

        # Store result in request state
        request.state.rate_limit_result = result

        limit = self.limiter.config.max_attempts
        if not result.allowed:
            body, headers = too_many_requests(result, limit)
            return JSONResponse(body, status_code=429, headers=headers)

        # Process request
        response = await call_next(request)

        response.headers.update(rate_limit_headers(result, limit))
        return response


def report_login(request: Request, *, success: bool) -> None:
    """Tell `LoginRateLimitMiddleware` how this sign-in went.

    Call it from the login handler. An attempt not reported as a success
    counts as a failure.
    """
    request.state.login_succeeded = success


class LoginRateLimitMiddleware(BaseHTTPMiddleware):
    """Specialized middleware for rate limiting login attempts.

    Records successful/failed attempts and resets on success. It limits
    per client IP only, so the limiter must have ``by_ip``: the account
    tried is in the form, which the middleware doesn't read. To limit per
    account too, use `neozen.web.rate_limit.SignInAttempt` in the handler.

    Example:
        from starlette.middleware import Middleware
        from neozen.ext.starlette.rate_limit import LoginRateLimitMiddleware

        app = Starlette(
            middleware=[
                Middleware(
                    LoginRateLimitMiddleware,
                    limiter=limiter,
                    login_path="/login",
                ),
            ],
        )
    """

    def __init__(
        self,
        app: ASGIApp,
        limiter: RateLimiter,
        login_path: str = "/login",
        action: str = "login",
    ) -> None:
        """Initialize middleware.

        Args:
            app: ASGI application.
            limiter: RateLimiter instance.
            login_path: Path to the login endpoint.
            action: Action name for rate limit key.
        """
        if not limiter.config.by_ip:
            msg = "LoginRateLimitMiddleware limits per IP: it needs by_ip=True."
            raise ValueError(msg)
        super().__init__(app)
        self.limiter = limiter
        self.login_path = login_path
        self.action = action

    async def dispatch(
        self, request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        """Process login request with rate limiting.

        Args:
            request: Incoming request.
            call_next: Next middleware/handler.

        Returns:
            Response.
        """
        # Only rate limit POST to login path
        if request.url.path != self.login_path or request.method != "POST":
            return await call_next(request)

        attempt = SignInAttempt.start(
            self.limiter, get_client_ip(request), action=self.action
        )
        result = await attempt.check()
        if not result.allowed:
            body, headers = too_many_requests(
                result,
                self.limiter.config.max_attempts,
                "Too many login attempts. Please try again later.",
            )
            return JSONResponse(body, status_code=429, headers=headers)

        try:
            return await call_next(request)
        finally:  # a handler that fails counts too: not a free guess
            success = getattr(request.state, "login_succeeded", False)
            await attempt.record(success=success)


__all__ = [
    "LoginRateLimitMiddleware",
    "RateLimitMiddleware",
    "get_client_ip",
    "report_login",
]
