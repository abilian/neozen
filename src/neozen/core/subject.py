"""Subject model for NeoZen."""

from __future__ import annotations

import typing

from neozen.core.models import NeoZenModel


class Subject(NeoZenModel):
    """Base class for authenticated subjects (users, services, etc.)."""

    id: typing.Any


class SubjectLike(typing.Protocol):
    """What the web layer reads of a signed-in subject: its `id`.

    The host's own model, or NeoZen's, matches without subclassing.
    """

    @property
    def id(self) -> typing.Any: ...


__all__ = ["Subject", "SubjectLike"]
