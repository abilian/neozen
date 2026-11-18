"""Sending people to sign in, and back."""

from __future__ import annotations

from urllib.parse import urlencode, urlsplit


def local_path(url: str | None) -> str | None:
    """`url` if it is a path on this site, else None (no open redirect).

    Check `next` with this before redirecting to it after sign-in. Control
    characters are refused: browsers drop tabs and newlines from a
    Location, so `/\\t/evil.test` would become `//evil.test`.
    """
    if not url or not url.startswith("/") or url.startswith(("//", "/\\")):
        return None
    if any(ord(char) < 0x20 or char == "\x7f" for char in url):
        return None
    parts = urlsplit(url)
    if parts.scheme or parts.netloc:
        return None
    return url


def login_url_with_next(login_url: str, path: str, query: str = "") -> str:
    """`login_url`, with a `next` to come back to `path` and `query`.

    Only the path, not the absolute URL: it passes `local_path`, and isn't
    built from the request's Host header.
    """
    target = f"{path}?{query}" if query else path
    separator = "&" if "?" in login_url else "?"
    return f"{login_url}{separator}{urlencode({'next': target})}"


__all__ = ["local_path", "login_url_with_next"]
