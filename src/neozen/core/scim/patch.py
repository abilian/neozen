"""SCIM PATCH (RFC 7644 §3.5.2), on a resource's JSON form.

What identity providers send to update and deprovision users: Entra ID
and Okta deactivate a user with `replace` on `active`. Paths are an
attribute (`active`) or one of its sub-attributes (`name.givenName`).
A path with a value filter (`emails[type eq "work"].value`) changes
nothing: a multi-valued attribute is replaced whole, with no path.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from typing import Any

from neozen.core.scim.errors import SCIMError, SCIMValidationError
from neozen.core.scim.models import SchemaUri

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
    if SchemaUri.PATCH_OP.value not in payload.get("schemas", []):
        msg = f"A PATCH request has the schema {SchemaUri.PATCH_OP.value}"
        raise SCIMValidationError(msg)
    operations = payload.get("Operations")
    if not isinstance(operations, list) or not operations:
        msg = "A PATCH request has Operations"
        raise SCIMValidationError(msg)
    patched = copy.deepcopy(dict(resource))
    for operation in operations:
        _apply(patched, operation)
    return patched


def _apply(resource: dict[str, Any], operation: Any) -> None:
    if not isinstance(operation, Mapping):
        msg = "Each operation is an object"
        raise SCIMValidationError(msg)
    op = str(operation.get("op", "")).lower()
    if op not in _OPS:
        msg = f"Unknown PATCH op {operation.get('op')!r}"
        raise SCIMValidationError(msg)
    path = operation.get("path")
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
    # The core schema's URI may prefix the path.
    path = path.removeprefix(f"{SchemaUri.USER.value}:")
    return path.split(".")


__all__ = ["apply_patch"]
