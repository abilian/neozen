"""Stub SCIM adapters shared by the SCIM unit tests: in memory."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from neozen.core.scim.models import Group, User
from neozen.core.scim.patch import MembersPatch


class MockUserAdapter:
    def __init__(self) -> None:
        self._users: dict[str, User] = {}
        self._counter = 0

    async def create(self, user: User) -> User:
        self._counter += 1
        user.id = f"user_{self._counter}"
        self._users[user.id] = user
        return user

    async def get(self, user_id: str) -> User | None:
        return self._users.get(user_id)

    async def get_by_username(self, user_name: str) -> User | None:
        for u in self._users.values():
            if u.user_name == user_name:
                return u
        return None

    async def update(self, user_id: str, user: User) -> User:
        user.id = user_id
        self._users[user_id] = user
        return user

    async def delete(self, user_id: str) -> None:
        del self._users[user_id]

    async def list_all(self) -> list[User]:
        return list(self._users.values())


class MockGroupAdapter:
    def __init__(self) -> None:
        self._groups: dict[str, Group] = {}
        self._counter = 0

    async def create(self, group: Group) -> Group:
        self._counter += 1
        group.id = f"group_{self._counter}"
        self._groups[group.id] = group
        return group

    async def get(self, group_id: str, *, members: bool = True) -> Group | None:
        return self._groups.get(group_id)

    async def get_by_display_name(self, display_name: str) -> Group | None:
        for g in self._groups.values():
            if g.display_name == display_name:
                return g
        return None

    async def update(self, group_id: str, group: Group) -> Group:
        group.id = group_id
        self._groups[group_id] = group
        return group

    async def patch(
        self, group_id: str, changes: Mapping[str, Any], members: MembersPatch
    ) -> None:
        """Not asked by these tests."""
        raise NotImplementedError

    async def delete(self, group_id: str) -> None:
        del self._groups[group_id]

    async def list_all(self, *, members: bool = True) -> list[Group]:
        return list(self._groups.values())
