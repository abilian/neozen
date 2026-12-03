"""Helpers for an application's tests of its authorization."""

from __future__ import annotations

from collections.abc import Callable, Collection, Hashable, Iterable
from dataclasses import dataclass

from neozen.core.authz.models import Permission, Role


@dataclass(frozen=True)
class Disagreement[S, K]:
    """A row the check and the list answer differently about.

    Attributes:
        subject: Whom it was asked about
        row: The row's key
        allowed: True when the check allows the row and the list leaves it
            out; False when the list shows a row the check refuses
    """

    subject: S
    row: K
    allowed: bool


def disagreements[S, R, K: Hashable](
    subjects: Iterable[S],
    rows: Iterable[R],
    check: Callable[[S, R], bool],
    listed: Callable[[S], Collection[K]],
    key: Callable[[R], K],
) -> list[Disagreement[S, K]]:
    """Where a list's filter and the check of one row disagree.

    For each subject, the rows `check` allows that `listed` leaves out, and
    the reverse. Pure: the test runs its own query for `listed`, sync or
    async, before. Rows and subjects should cover every case of the rule:
    owner, member, outsider, anonymous; private and public.

    Example:
        found = {s: set(run(query_visible(s))) for s in subjects}
        assert disagreements(
            subjects, issues, can_see, found.__getitem__, key=lambda i: i.id
        ) == []
    """
    rows = list(rows)
    found: list[Disagreement[S, K]] = []
    for subject in subjects:
        shown = set(listed(subject))
        for row in rows:
            allowed = check(subject, row)
            if allowed != (key(row) in shown):
                found.append(Disagreement(subject, key(row), allowed))
    return found


def ungranted(permissions: Iterable[str], roles: Iterable[Role]) -> frozenset[str]:
    """The permissions no role grants: a typo (``project:raed``), or a
    permission the roles were never given.

    Raises:
        ValueError: A string that isn't a permission
    """
    roles = list(roles)
    return frozenset(
        p
        for p in permissions
        if not any(r.has_permission(Permission.parse(p)) for r in roles)
    )


__all__ = ["Disagreement", "disagreements", "ungranted"]
