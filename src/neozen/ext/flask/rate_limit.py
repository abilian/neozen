"""Rate limiting for NeoZen Flask extension.

Provides rate limiting decorators and middleware for protecting endpoints
against brute force attacks.
"""

from __future__ import annotations

import inspect
import typing
from functools import partial, wraps

from flask import Response, g, jsonify, make_response, request
from flask.typing import ResponseReturnValue

from neozen.core.security import RateLimiter, RateLimitResult
from neozen.core.sync import run_sync
from neozen.web.rate_limit import rate_limit_headers, too_many_requests

if typing.TYPE_CHECKING:
    from collections.abc import Callable

    F = typing.TypeVar("F", bound=Callable[..., typing.Any])


def get_client_ip() -> str:
    """Return the client IP address of the current Flask request.

    Forwarded headers (``X-Forwarded-For``, ``X-Real-IP``) are ignored:
    any client can set them, which would let it pick a fresh address for
    each request and dodge rate limits and lockout. Behind a reverse proxy,
    let the server rewrite the peer address for trusted proxies only
    (uvicorn ``--proxy-headers --forwarded-allow-ips``, Werkzeug ``ProxyFix``).
    """
    return request.remote_addr or "unknown"


def _refusal(
    limiter: RateLimiter,
    action: str,
    get_subject_id: Callable[[], str | None] | None,
    on_limited: Callable[[RateLimitResult], Response | None] | None,
) -> ResponseReturnValue | None:
    """Count this request; the answer if it is over the limit, else None."""
    key = limiter.make_key(
        ip_address=get_client_ip(),
        subject_id=get_subject_id() if get_subject_id else None,
        action=action,
    )
    result = run_sync(limiter.check(key, increment=True))

    # Store result in g for access in view
    g.rate_limit_result = result

    if result.allowed:
        return None
    if on_limited and (custom_response := on_limited(result)):
        return custom_response
    return _too_many_requests(result, limiter.config.max_attempts)


def _with_headers(limiter: RateLimiter, response: ResponseReturnValue) -> Response:
    # make_response: a view may return a dict or a tuple, not a Response.
    made = make_response(response)
    made.headers.update(
        rate_limit_headers(g.rate_limit_result, limiter.config.max_attempts)
    )
    return made


def rate_limit(
    limiter: RateLimiter,
    *,
    action: str = "request",
    get_subject_id: Callable[[], str | None] | None = None,
    on_limited: Callable[[RateLimitResult], Response | None] | None = None,
) -> Callable[[F], F]:
    """Decorator to apply rate limiting to a Flask view.

    Args:
        limiter: The RateLimiter instance to use.
        action: Action name for the rate limit key (default: "request").
        get_subject_id: Optional callable to get subject ID for rate limiting.
        on_limited: Optional callback when rate limited. If None, returns 429.

    Returns:
        Decorator function.

    Example:
        limiter = RateLimiter(config, store)

        @app.route("/login", methods=["POST"])
        @rate_limit(limiter, action="login")
        def login():
            # Handle login...

        # With subject ID extraction
        @app.route("/api/action", methods=["POST"])
        @rate_limit(
            limiter,
            action="api",
            get_subject_id=lambda: current_user.id if current_user else None
        )
        def api_action():
            # Handle action...
    """

    def decorator(f: F) -> F:
        refusal = partial(_refusal, limiter, action, get_subject_id, on_limited)

        if inspect.iscoroutinefunction(f):

            @wraps(f)
            async def async_view(*args: typing.Any, **kwargs: typing.Any) -> typing.Any:
                if (response := refusal()) is not None:
                    return response
                return _with_headers(limiter, await f(*args, **kwargs))

            return typing.cast("F", async_view)

        @wraps(f)
        def sync_view(*args: typing.Any, **kwargs: typing.Any) -> typing.Any:
            if (response := refusal()) is not None:
                return response
            return _with_headers(limiter, f(*args, **kwargs))

        return typing.cast("F", sync_view)

    return decorator


class FlaskRateLimitMiddleware:
    """Flask middleware for global rate limiting.

    Applies rate limiting to all requests matching configured paths.

    Example:
        from flask import Flask
        from neozen.ext.flask.rate_limit import FlaskRateLimitMiddleware

        app = Flask(__name__)
        middleware = FlaskRateLimitMiddleware(
            limiter=limiter,
            paths=["/login", "/register", "/forgot-password"],
        )
        middleware.init_app(app)
    """

    def __init__(
        self,
        limiter: RateLimiter,
        paths: list[str] | None = None,
        action: str = "request",
    ) -> None:
        """Initialize middleware.

        Args:
            limiter: RateLimiter instance.
            paths: Paths to rate limit. If None, limits all paths.
            action: Action name for rate limit key.
        """
        self.limiter = limiter
        self.paths = set(paths) if paths else None
        self.action = action
        self._app = None

    def init_app(self, app: typing.Any) -> None:
        """Initialize the middleware with a Flask app.

        Args:
            app: Flask application instance.
        """
        self._app = app
        app.before_request(self._check_rate_limit)
        app.after_request(self._add_headers)

    def _check_rate_limit(self) -> Response | None:
        """Check rate limit before request."""
        # Check if path should be rate limited
        if self.paths and request.path not in self.paths:
            return None

        ip_address = get_client_ip()
        key = self.limiter.make_key(
            ip_address=ip_address,
            action=self.action,
        )

        result = run_sync(self.limiter.check(key, increment=True))

        g.rate_limit_result = result

        if not result.allowed:
            return _too_many_requests(result, self.limiter.config.max_attempts)

        return None

    def _add_headers(self, response: Response) -> Response:
        """Add rate limit headers to response."""
        result = getattr(g, "rate_limit_result", None)
        if result:
            response.headers.update(
                rate_limit_headers(result, self.limiter.config.max_attempts)
            )
        return response


def _too_many_requests(result: RateLimitResult, limit: int) -> Response:
    body, headers = too_many_requests(result, limit)
    response = jsonify(body)
    response.status_code = 429
    response.headers.update(headers)
    return response


__all__ = [
    "FlaskRateLimitMiddleware",
    "get_client_ip",
    "rate_limit",
]
