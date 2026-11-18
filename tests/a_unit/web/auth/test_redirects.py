"""Sending people to sign in, and back."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

from neozen.web.auth.redirects import local_path, login_url_with_next


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.test",
        "//evil.test",
        "/\\evil.test",
        "/\t/evil.test",
        "/\n/evil.test",
        "/\r/evil.test",
        "/ok\x7f",
        "evil.test",
        "",
        None,
    ],
)
def test_only_paths_on_this_site_pass(url: str | None) -> None:
    assert local_path(url) is None


def test_a_path_passes() -> None:
    assert local_path("/dashboard?tab=1") == "/dashboard?tab=1"


def test_next_comes_back_to_the_path_and_query() -> None:
    url = login_url_with_next("/login", "/oauth/authorize", "client_id=a&state=b")

    query = parse_qs(urlsplit(url).query)
    assert url.startswith("/login?next=")
    assert query["next"] == ["/oauth/authorize?client_id=a&state=b"]
    assert local_path(query["next"][0]) == query["next"][0]


def test_next_joins_an_existing_query() -> None:
    assert login_url_with_next("/login?a=1", "/x").startswith("/login?a=1&next=")
