"""The console mounted under a path: by a host app, or behind a proxy."""

from __future__ import annotations

import re
from typing import Any, cast

import pytest
from litestar import Litestar, asgi
from litestar.testing import TestClient as LitestarClient
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.routing import Mount
from starlette.testclient import TestClient as StarletteClient
from starlette.types import ASGIApp

from neozen.admin import AdminConfig, create_admin_app

from .conftest import SECRET_KEY
from .test_admin_auth import _create_subject

PREFIX = "/admin"
# An absolute URL the console would have written for itself.
_ABSOLUTE = re.compile(r'(?<!<base )(?:href|action|src|hx-get|hx-post)="(/[^"]*)"')
_ASSET = re.compile(r'(?:href|src)="(static/[^"?]+)')


def _client(host: str, db_url: str) -> tuple[Any, str]:
    """A client of the console, and the path the browser asks for it at."""
    mount_path = PREFIX if host == "litestar" else ""
    console = create_admin_app(
        AdminConfig(db_url=db_url, secret_key=SECRET_KEY, mount_path=mount_path)
    )
    if host == "starlette":
        # A host with sessions of its own, as most have.
        app = Starlette(
            # Litestar types the ASGI scope as TypedDicts, Starlette as a mapping.
            routes=[Mount(PREFIX, app=cast("ASGIApp", console))],
            middleware=[Middleware(SessionMiddleware, secret_key="host-secret")],
        )
        return StarletteClient(app, base_url="https://testserver.local"), PREFIX
    if host == "litestar":

        @asgi(PREFIX, is_mount=True, copy_scope=True)
        async def mounted(scope: Any, receive: Any, send: Any) -> None:
            await console(scope, receive, send)

        app = Litestar(route_handlers=[mounted])
        return LitestarClient(app, base_url="https://testserver.local"), PREFIX
    # A proxy at a path prefix (uvicorn --root-path): it says so in root_path,
    # and the path includes it (ASGI).
    client = LitestarClient(
        console, base_url="https://testserver.local", root_path=PREFIX
    )
    return client, PREFIX


def _is_mounted(html: str) -> bool:
    """Every URL relative to a base at the mount point."""
    return f'<base href="{PREFIX}/">' in html and not _ABSOLUTE.findall(html)


@pytest.mark.parametrize("host", ["starlette", "litestar", "proxy"])
def test_the_console_works_where_it_is_mounted(host: str, db_url: str) -> None:
    """It assumed the root of its host: links, assets, redirects, startup."""
    client, at = _client(host, db_url)
    with client:
        page = client.get(f"{at}/login")  # the first request sets it up
        assert page.status_code == 200
        assert _is_mounted(page.text)
        assets = _ASSET.findall(page.text)
        assert assets
        for asset in assets:
            assert client.get(f"{at}/{asset}").status_code == 200

        _create_subject(db_url, "a@example.com", "secret", "admin")
        client.headers["x-csrftoken"] = client.cookies["csrftoken"]
        signed_in = client.post(
            f"{at}/login",
            data={"email": "a@example.com", "password": "secret"},
            follow_redirects=False,
        )
        assert signed_in.headers["location"] == f"{PREFIX}/"

        users = client.get(f"{at}/users")
        assert users.status_code == 200
        assert _is_mounted(users.text)

        out = client.post(f"{at}/logout", follow_redirects=False)
        assert out.headers["location"] == f"{PREFIX}/login"
