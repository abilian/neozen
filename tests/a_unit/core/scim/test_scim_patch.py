"""SCIM PATCH operations on a resource's JSON form."""

from __future__ import annotations

from typing import Any

import pytest

from neozen.core.scim.errors import SCIMError, SCIMValidationError
from neozen.core.scim.models import SchemaUri
from neozen.core.scim.patch import MembersPatch, apply_patch, split_members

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


def _ids(*ids: str) -> list[dict[str, str]]:
    return [{"value": i} for i in ids]


@pytest.mark.parametrize(
    ("operations", "expected"),
    [
        pytest.param(
            [{"op": "Add", "path": "members", "value": _ids("a", "b")}],
            MembersPatch(add={"a", "b"}),
            id="add",
        ),
        pytest.param(
            [{"op": "add", "path": "members", "value": {"value": "a"}}],
            MembersPatch(add={"a"}),
            id="add one, not in a list",
        ),
        pytest.param(
            [{"op": "add", "value": {"members": _ids("a")}}],
            MembersPatch(add={"a"}),
            id="add without a path",
        ),
        pytest.param(
            [{"op": "Remove", "path": "members", "value": _ids("a")}],
            MembersPatch(remove={"a"}),
            id="remove by value",
        ),
        pytest.param(
            [{"op": "remove", "path": 'members[value eq "a"]'}],
            MembersPatch(remove={"a"}),
            id="remove by path",
        ),
        pytest.param(
            [{"op": "remove", "path": 'members[value eq "a" or value eq "b"]'}],
            MembersPatch(remove={"a", "b"}),
            id="remove several by path",
        ),
        pytest.param(
            [{"op": "remove", "path": f'{SchemaUri.GROUP}:Members[Value EQ "a"]'}],
            MembersPatch(remove={"a"}),
            id="remove by full path, in another case",
        ),
        pytest.param(
            [{"op": "Remove", "path": "members", "value": []}],
            MembersPatch(),
            id="remove nobody",
        ),
        pytest.param(
            [{"op": "remove", "path": "members"}],
            MembersPatch(replace=set()),
            id="remove everyone",
        ),
        pytest.param(
            [{"op": "replace", "path": "members", "value": _ids("a")}],
            MembersPatch(replace={"a"}),
            id="replace",
        ),
        pytest.param(
            [{"op": "replace", "value": {"members": []}}],
            MembersPatch(replace=set()),
            id="replace by nobody",
        ),
        # In order: the last operation about someone counts.
        pytest.param(
            [
                {"op": "add", "path": "members", "value": _ids("a", "b")},
                {"op": "remove", "path": 'members[value eq "a"]'},
            ],
            MembersPatch(add={"b"}, remove={"a"}),
            id="add then remove",
        ),
        pytest.param(
            [
                {"op": "remove", "path": 'members[value eq "a"]'},
                {"op": "add", "path": "members", "value": _ids("a")},
            ],
            MembersPatch(add={"a"}),
            id="remove then add",
        ),
        pytest.param(
            [
                {"op": "add", "path": "members", "value": _ids("z")},
                {"op": "replace", "path": "members", "value": _ids("a", "b")},
                {"op": "add", "path": "members", "value": _ids("c")},
                {"op": "remove", "path": 'members[value eq "a"]'},
            ],
            MembersPatch(replace={"b", "c"}),
            id="replace among others",
        ),
    ],
)
def test_what_a_patch_does_to_members(
    operations: list[dict[str, Any]], expected: MembersPatch
) -> None:
    assert split_members(_patch(*operations)) == (expected, None)


def test_the_rest_of_a_patch_is_left_to_apply_patch() -> None:
    members, rest = split_members(
        _patch(
            {"op": "Replace", "value": {"displayName": "X", "members": _ids("a")}},
            {"op": "add", "path": "externalId", "value": "x1"},
        )
    )

    assert members == MembersPatch(replace={"a"})
    assert rest is not None
    assert apply_patch({"displayName": "S"}, rest) == {
        "displayName": "X",
        "externalId": "x1",
    }


@pytest.mark.parametrize(
    "operation",
    [
        {"op": "replace", "path": 'members[value eq "a"]', "value": _ids("b")},
        {"op": "add", "path": 'members[value eq "a"]', "value": _ids("b")},
        {"op": "remove", "path": 'members[value ne "a"]'},
        {"op": "remove", "path": 'members[display eq "Ann"]'},
        {"op": "remove", "path": 'members[value eq "a" and type eq "User"]'},
        {"op": "remove", "path": 'members[not (value eq "a")]'},
        {"op": "remove", "path": 'members[value eq "a"].display'},
        {"op": "remove", "path": "members.display"},
        {"op": "remove", "path": "members[value eq"},
        {"op": "remove", "path": "members[]"},
        {"op": "remove", "path": "members", "value": None},
        {"op": "add", "path": "members"},
        {"op": "add", "path": "members", "value": ["a"]},
        {"op": "add", "path": "members", "value": [{"value": {"x": 1}}]},
        {"op": "remove", "path": ["members"]},
    ],
    ids=str,
)
def test_a_change_of_members_not_understood_is_refused(
    operation: dict[str, Any],
) -> None:
    """Ignored, it would leave someone in, and read as everyone, take them out."""
    with pytest.raises(SCIMError) as refused:
        split_members(_patch(operation))

    assert refused.value.status == 400


def test_a_removal_without_a_path_has_no_target() -> None:
    members, rest = split_members(_patch({"op": "remove", "value": {"members": []}}))

    assert members == MembersPatch()
    assert rest is not None
    with pytest.raises(SCIMError) as refused:
        apply_patch({}, rest)
    assert refused.value.scim_type == "noTarget"
