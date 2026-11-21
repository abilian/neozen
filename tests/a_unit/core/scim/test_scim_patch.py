"""SCIM PATCH operations on a resource's JSON form."""

from __future__ import annotations

from typing import Any

import pytest

from neozen.core.scim.errors import SCIMError, SCIMValidationError
from neozen.core.scim.models import SchemaUri
from neozen.core.scim.patch import apply_patch

USER = {"userName": "ada@example.com", "active": True, "name": {"givenName": "Ada"}}


def _patch(*operations: dict[str, Any]) -> dict[str, Any]:
    return {"schemas": [SchemaUri.PATCH_OP.value], "Operations": list(operations)}


def test_replace_with_a_path() -> None:
    patched = apply_patch(
        USER, _patch({"op": "replace", "path": "active", "value": False})
    )

    assert patched["active"] is False
    assert USER["active"] is True  # the original is left alone


def test_entra_ids_capitalized_op_and_string_boolean() -> None:
    patched = apply_patch(
        USER, _patch({"op": "Replace", "path": "active", "value": "False"})
    )

    assert patched["active"] is False


def test_replace_without_a_path_merges_the_value() -> None:
    patched = apply_patch(
        USER,
        _patch({"op": "replace", "value": {"active": False, "userName": "a@b.c"}}),
    )

    assert (patched["active"], patched["userName"]) == (False, "a@b.c")


def test_a_sub_attribute_path() -> None:
    patched = apply_patch(
        USER, _patch({"op": "add", "path": "name.familyName", "value": "Lovelace"})
    )

    assert patched["name"] == {"givenName": "Ada", "familyName": "Lovelace"}


def test_the_schema_prefix_is_allowed_in_a_path() -> None:
    path = f"{SchemaUri.USER.value}:active"
    patched = apply_patch(USER, _patch({"op": "replace", "path": path, "value": False}))

    assert patched["active"] is False


def test_remove() -> None:
    patched = apply_patch(USER, _patch({"op": "remove", "path": "name.givenName"}))

    assert patched["name"] == {}


def test_a_filtered_path_changes_nothing() -> None:
    operation = {"op": "replace", "path": 'emails[type eq "work"].value', "value": "x"}

    assert apply_patch(USER, _patch(operation)) == USER


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"Operations": [{"op": "replace", "value": {}}]}, id="no schema"),
        pytest.param(_patch(), id="no operations"),
        pytest.param(_patch({"op": "move", "path": "active"}), id="unknown op"),
        pytest.param(_patch({"op": "replace", "path": "active"}), id="no value"),
        pytest.param(_patch({"op": "add", "value": "x"}), id="no path, not an object"),
    ],
)
def test_malformed_patches_are_refused(payload: dict[str, Any]) -> None:
    with pytest.raises(SCIMValidationError):
        apply_patch(USER, payload)


def test_remove_without_a_path_is_no_target() -> None:
    with pytest.raises(SCIMError) as refused:
        apply_patch(USER, _patch({"op": "remove"}))

    assert refused.value.to_response()["scimType"] == "noTarget"
