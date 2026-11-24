"""What a scope can be."""

from __future__ import annotations

from typing import Any

import pytest

from neozen.core.authz import Scope, ScopeType, organization, resource


def test_an_organization_and_a_resource() -> None:
    assert organization("o1") == Scope(ScopeType.ORGANIZATION, "o1")
    assert resource("project", "42") == Scope(ScopeType.RESOURCE, "42", "project")
    assert resource("project", "42") != resource("document", "42")


@pytest.mark.parametrize("arguments", [("", "42"), ("project", "")])
def test_a_resource_has_a_type_and_an_id(arguments: tuple[str, str]) -> None:
    with pytest.raises(ValueError, match="its type and its id"):
        resource(*arguments)


def test_an_organization_has_an_id() -> None:
    with pytest.raises(ValueError, match="its id"):
        organization("")


@pytest.mark.parametrize(
    "arguments",
    [
        (ScopeType.GLOBAL, "x"),
        (ScopeType.ORGANIZATION, "o1", "project"),
        (ScopeType.TEAM, "t1", "project"),
    ],
    ids=["global", "typed organization", "typed team"],
)
def test_what_isnt_a_scope(arguments: Any) -> None:
    with pytest.raises(ValueError, match=r"GLOBAL|resource_type"):
        Scope(*arguments)
