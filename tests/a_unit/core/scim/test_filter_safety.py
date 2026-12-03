"""A SCIM filter can't crash the server or read what it shouldn't."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime

import pytest

from neozen.core.scim.errors import SCIMFilterError, SCIMValidationError
from neozen.core.scim.filter_parser import parse_filter
from neozen.core.scim.models import User


@dataclasses.dataclass
class Kind:
    name: str = "default"
    since: datetime = dataclasses.field(
        default_factory=lambda: datetime(2020, 1, 1, tzinfo=UTC)
    )


@dataclasses.dataclass
class Resource:
    user_name: str = "alice"
    kind: type[Kind] = Kind  # a class, not an instance
    password: str = "s3cret"
    age: int = 30
    last_modified: datetime = dataclasses.field(
        default_factory=lambda: datetime(2020, 1, 1, tzinfo=UTC)
    )

    def to_dict(self) -> dict:
        return {}


def _matches(expression: str) -> bool:
    return parse_filter(expression).matches(Resource())


def test_comparing_dates_works() -> None:
    """The example of RFC 7644 itself: it used to be a 500."""
    assert _matches('lastModified gt "2011-05-13T04:42:34+00:00"')
    assert not _matches('lastModified lt "2011-05-13T04:42:34+00:00"')


def test_an_impossible_comparison_is_a_client_error() -> None:
    with pytest.raises(SCIMFilterError):
        _matches('age gt "not a number"')
    with pytest.raises(SCIMFilterError):
        _matches('lastModified gt "not a date"')


def test_password_is_not_an_oracle() -> None:
    assert not _matches('password sw "s"')
    assert not _matches("password pr")


def test_methods_are_not_attributes() -> None:
    assert not _matches("to_dict pr")
    assert not _matches("to_dict gt 1")


def test_a_class_has_no_attributes() -> None:
    """A dataclass's class gave its defaults, or crashed on a factory's."""
    assert not _matches('kind.name eq "default"')
    assert not _matches("kind.since pr")


def test_a_non_string_username_is_refused() -> None:
    with pytest.raises(SCIMValidationError):
        User.from_dict({"userName": 123})
