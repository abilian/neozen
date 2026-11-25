"""SCIM PATCH (RFC 7644 §3.5.2), on a resource's JSON form.

What identity providers send to update and deprovision users: Entra ID
and Okta deactivate a user with `replace` on `active`. Paths are an
attribute (`active`) or one of its sub-attributes (`name.givenName`).
A path with a value filter (`emails[type eq "work"].value`) changes
nothing: a multi-valued attribute is replaced whole, with no path.

A group's `members` are the exception (`split_members`): they are read as
additions and removals, not applied to a list, which may be long and
which another request may be changing.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from neozen.core.scim.errors import SCIMError, SCIMValidationError
from neozen.core.scim.filter_parser import (
    Conjunction,
    FilterExpression,
    FilterOp,
    SimpleExpression,
    parse_filter,
)
from neozen.core.scim.models import (
    GroupMember,
    SchemaUri,
    attribute_name,
    is_storable,
    parse_resource,
)

_OPS = ("add", "replace", "remove")
# Sent as strings by Entra ID ("False").
_BOOLEANS = {"true": True, "false": False}


def apply_patch(
    resource: Mapping[str, Any], payload: Mapping[str, Any]
) -> dict[str, Any]:
    """`resource` with the operations of a PatchOp `payload` applied.

    Raises:
        SCIMValidationError: Not a PatchOp, an unknown op, a `remove`
            without a path, an `add` or `replace` without a value.
    """
    patched = copy.deepcopy(dict(resource))
    for operation in _operations(payload):
        _apply(patched, operation)
    return patched


@dataclass
class MembersPatch:
    """What a PATCH does to a group's members.

    Attributes:
        replace: The whole list, if it was replaced or emptied; `add` and
            `remove` are then empty.
        add: Who to add, member already or not.
        remove: Who to remove, member or not.
    """

    replace: set[str] | None = None
    add: set[str] = field(default_factory=set)
    remove: set[str] = field(default_factory=set)

    def _add(self, ids: set[str]) -> None:
        if self.replace is not None:
            self.replace |= ids
            return
        self.add |= ids
        self.remove -= ids

    def _remove(self, ids: set[str]) -> None:
        if self.replace is not None:
            self.replace -= ids
            return
        self.remove |= ids
        self.add -= ids

    def _replace(self, ids: set[str]) -> None:
        self.replace, self.add, self.remove = ids, set(), set()


def split_members(
    payload: Mapping[str, Any],
) -> tuple[MembersPatch, dict[str, Any] | None]:
    """What a group's PATCH does to its members, and a PATCH of the rest.

    The rest is None when there is nothing else. A removal names its
    members in the path (RFC 7644: `members[value eq "…"]`) or, as Entra ID
    does, in a value (`members`, with a list). Without either it removes
    them all.

    Raises:
        SCIMError: The payload isn't a PatchOp, or the path of an operation
            on members isn't one of these.
    """
    members = MembersPatch()
    rest: list[dict[str, Any]] = []
    for operation in _operations(payload):
        op, path, value = operation["op"], operation.get("path"), operation.get("value")
        if not path and op != "remove" and isinstance(value, Mapping):
            others = dict(value)
            for name in [n for n in others if _attribute(n) == "members"]:
                _change_members(members, op, name, {"value": others.pop(name)})
            if others:
                rest.append({**operation, "value": others})
        elif path and _attribute(path) == "members":
            _change_members(members, op, path, operation)
        else:
            rest.append(operation)
    return members, {**payload, "Operations": rest} if rest else None


def _attribute(path: str) -> str:
    """The attribute a path is about."""
    return attribute_name(_bare(path).partition("[")[0].partition(".")[0].strip())


def _change_members(
    members: MembersPatch, op: str, path: str, operation: Mapping[str, Any]
) -> None:
    path = _bare(path)
    _, bracket, condition = path.partition("[")
    if bracket:
        if op != "remove" or not condition.endswith("]"):
            raise _invalid_path(path)
        members._remove(_named(parse_filter(condition[:-1]), path))
        return
    if path.lower() != "members":  # members.display, say
        raise _invalid_path(path)
    if op == "remove" and "value" not in operation:
        members._replace(set())
        return
    if "value" not in operation:
        msg = f"{op} needs a value"
        raise SCIMValidationError(msg)
    ids = _member_ids(operation["value"])
    if op == "add":
        members._add(ids)
    elif op == "remove":
        members._remove(ids)
    else:
        members._replace(ids)


def _member_ids(value: Any) -> set[str]:
    entries = value if isinstance(value, list) else [value]
    return {parse_resource(GroupMember.from_dict, entry).value for entry in entries}


def _named(condition: FilterExpression, path: str) -> set[str]:
    """The ids of `value eq "a"`, or of several with `or`."""
    if isinstance(condition, Conjunction) and condition.op == "or":
        return _named(condition.left, path) | _named(condition.right, path)
    if (
        isinstance(condition, SimpleExpression)
        and condition.op == FilterOp.EQ
        and condition.attribute.lower() == "value"
        and isinstance(condition.value, str)
        and is_storable(condition.value)
    ):
        return {condition.value}
    raise _invalid_path(path)


def _invalid_path(path: str) -> SCIMError:
    return SCIMError(
        f"Can't change members at {path!r}", status=400, scim_type="invalidPath"
    )


def _operations(payload: object) -> list[dict[str, Any]]:
    """A PatchOp's operations, their `op` in lower case.

    Raises:
        SCIMValidationError: Not a PatchOp, or an unknown op.
    """
    if not isinstance(payload, Mapping):
        msg = "Request body must be a JSON object"
        raise SCIMValidationError(msg)
    payload = _named_as_written(payload)
    schemas = payload.get("schemas")
    if not isinstance(schemas, list) or SchemaUri.PATCH_OP.value not in schemas:
        msg = f"A PATCH request has the schema {SchemaUri.PATCH_OP.value}"
        raise SCIMValidationError(msg)
    operations = payload.get("Operations")
    if not isinstance(operations, list) or not operations:
        msg = "A PATCH request has Operations"
        raise SCIMValidationError(msg)
    return [_operation(operation) for operation in operations]


def _operation(operation: Any) -> dict[str, Any]:
    if not isinstance(operation, Mapping):
        msg = "Each operation is an object"
        raise SCIMValidationError(msg)
    operation = _named_as_written(operation)
    op = str(operation.get("op", "")).lower()
    if op not in _OPS:
        msg = f"Unknown PATCH op {operation.get('op')!r}"
        raise SCIMValidationError(msg)
    path = operation.get("path")
    if path is not None and not isinstance(path, str):
        msg = "path must be a string"
        raise SCIMValidationError(msg)
    return {**operation, "op": op}


def _named_as_written(data: Mapping[str, Any]) -> dict[str, Any]:
    return {attribute_name(name): value for name, value in data.items()}


def _apply(resource: dict[str, Any], operation: Mapping[str, Any]) -> None:
    op, path = operation["op"], operation.get("path")
    if op == "remove":
        if not path:
            msg = "remove needs a path"
            raise SCIMError(msg, status=400, scim_type="noTarget")
        _remove(resource, path)
        return
    if "value" not in operation:
        msg = f"{op} needs a value"
        raise SCIMValidationError(msg)
    value = operation["value"]
    if not path:
        if not isinstance(value, Mapping):
            msg = f"{op} without a path needs an object as its value"
            raise SCIMValidationError(msg)
        for name, item in value.items():
            _set(resource, name, item)
        return
    _set(resource, path, value)


def _set(resource: dict[str, Any], path: str, value: Any) -> None:
    names = _names(path)
    if names is None:
        return
    if names == ["active"] and isinstance(value, str):
        value = _BOOLEANS.get(value.lower(), value)
    target = resource
    for name in names[:-1]:
        target = target.setdefault(name, {})
        if not isinstance(target, dict):
            msg = f"{path}: {name} has no sub-attributes"
            raise SCIMValidationError(msg)
    target[names[-1]] = value


def _remove(resource: dict[str, Any], path: str) -> None:
    names = _names(path)
    if names is None:
        return
    target = resource
    for name in names[:-1]:
        inner = target.get(name)
        if not isinstance(inner, dict):
            return
        target = inner
    target.pop(names[-1], None)


def _names(path: str) -> list[str] | None:
    """`name.givenName` as its attribute names; None for a filtered path."""
    if "[" in path:
        return None
    return [attribute_name(name) for name in _bare(path).split(".")]


def _bare(path: str) -> str:
    """A path without the core schema's URI, which may prefix it."""
    for schema in (SchemaUri.USER, SchemaUri.GROUP):
        prefix = f"{schema.value}:"
        if path.lower().startswith(prefix.lower()):
            return path[len(prefix) :]
    return path


__all__ = ["MembersPatch", "apply_patch", "split_members"]
