"""Tokens arrive from the outside: a strange one is only a wrong one."""

from __future__ import annotations

from neozen.core.crypto import get_token_hash


def test_a_non_ascii_token_hashes_like_any_other() -> None:
    assert get_token_hash("é", "key") != get_token_hash("e", "key")
