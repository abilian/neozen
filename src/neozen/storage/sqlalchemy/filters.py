"""List filters built from the roles and policies that decide one row.

"Which issues may this user see?" is a `WHERE` clause, from what `decide`
reads: the roles held, through `granting`, and the owner policies. A list
built with it and a check of one of its rows can't answer differently, as
long as every policy has a SQL form here.
"""

from __future__ import annotations

import typing
from collections.abc import Iterable, Mapping

from sqlalchemy import false, or_, true

from neozen.core.authz.decision import granting
from neozen.core.authz.models import HeldRole, Permission, Principal
from neozen.core.authz.policy import OwnerPolicy, Policy

if typing.TYPE_CHECKING:
    from sqlalchemy import ColumnElement
    from sqlalchemy.orm import QueryableAttribute

    # A model's attribute, or any column expression.
    type Column = ColumnElement[typing.Any] | QueryableAttribute[typing.Any]


def permitted(
    held: Iterable[HeldRole],
    policies: Iterable[Policy],
    subject_id: Principal,
    permission: str,
    model: type,
    *,
    organization: Column | None = None,
    resources: Mapping[str, Column] | None = None,
    checked_after: bool = False,
) -> ColumnElement[bool]:
    """The rows of `model` that `subject_id` may do `permission` on.

    True for all when a global role grants it; else the rows in an
    organization, or of a resource, where a role grants it, and those an
    `OwnerPolicy` gives the subject. OR it with the application's own
    clauses (public projects, say).

    Args:
        held: The subject's roles in force, everywhere
            (`RoleService.held_roles`); none for `ANONYMOUS`
        policies: The policies the check asks (`AuthorizationService`'s)
        subject_id: The subject, or `ANONYMOUS`
        permission: The permission asked of each row
        model: The class listed, whose attributes the owner policies name
        organization: The column holding a row's organization; without it,
            roles given in organizations count for no row
        resources: For each resource type, the column holding the id of
            that resource for a row: ``{"issue": Issue.id, "project":
            Issue.project_id}``, so a role on a project lists its issues
        checked_after: The caller checks each row it shows, so a policy
            without a SQL form may stand: one that denies hides the row
            then, and one that allows is missed by the list

    Raises:
        ValueError: A policy without a SQL form, and `checked_after` False:
            the list would show what the check refuses
    """
    required = Permission.parse(permission)
    held = list(held)
    clauses: list[ColumnElement[bool]] = []
    for policy in policies:
        if isinstance(policy, OwnerPolicy):
            if policy.applies_to(required) and isinstance(subject_id, str):
                column = getattr(model, policy.owner_attribute)
                value = _as_column(column, subject_id)
                if value is not None:
                    clauses.append(column == value)
        elif not checked_after:
            msg = (
                f"{type(policy).__name__} has no SQL form: check each row "
                "shown with the policies, and pass checked_after=True"
            )
            raise ValueError(msg)
    granted = granting(held, permission)
    if granted.everywhere:
        return true()
    columns: dict[str, Column] = dict(resources or {})
    in_scopes: list[tuple[Column, frozenset[str]]] = [
        (column, granting(held, permission, resource_type).resources)
        for resource_type, column in columns.items()
    ]
    if organization is not None:
        in_scopes.append((organization, granted.organizations))
    for column, ids in in_scopes:
        values = [v for i in sorted(ids) if (v := _as_column(column, i)) is not None]
        if values:
            clauses.append(column.in_(values))
    return or_(*clauses) if clauses else false()


def _as_column(column: Column, text: str) -> typing.Any:
    """An id, which NeoZen keeps as text, as the column stores it: an int, a
    UUID or text; None if it can't be one ("abc" isn't an int), when no row
    holds it.

    `OwnerPolicy` and the scopes compare ids as text; the database compares
    values of the column's type.
    """
    try:
        kind = column.type.python_type
    except NotImplementedError:
        return text
    if kind is str:
        return text
    try:
        return kind(text)
    except ValueError:
        return None


__all__ = ["permitted"]
