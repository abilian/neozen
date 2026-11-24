"""SCIM Groups endpoint."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from neozen.core.scim.models import Group, SchemaUri, parse_resource

if TYPE_CHECKING:
    from neozen.core.scim.service import SCIMGroupService


class GroupsEndpoint:
    """HTTP adapter for /Groups.

    - GET /Groups -> list (with filter, pagination, excludedAttributes)
    - GET /Groups/{id} -> get (with excludedAttributes)
    - POST /Groups -> create
    - PUT /Groups/{id} -> replace
    - PATCH /Groups/{id} -> patch (RFC 7644 §3.5.2), answered by a 204
    - DELETE /Groups/{id} -> delete

    Of `excludedAttributes`, `members` is heeded.
    """

    def __init__(self, service: SCIMGroupService) -> None:
        self.service = service

    async def list(self, query_params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Handle GET /Groups."""
        params = query_params or {}
        try:
            start_index = int(params.get("startIndex", 1))
        except (TypeError, ValueError):
            start_index = 1
        try:
            count = int(params.get("count", 100))
        except (TypeError, ValueError):
            count = 100

        filter_expr = params.get("filter")
        result = await self.service.list_groups(
            filter_expr=filter_expr,
            start_index=start_index,
            count=count,
            members=not _excludes_members(params),
        )
        return result.to_dict()

    async def get(
        self, group_id: str, query_params: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        group = await self.service.get_group(
            group_id, members=not _excludes_members(query_params or {})
        )
        return group.to_dict()

    async def create(self, payload: dict[str, Any]) -> dict[str, Any]:
        group = parse_resource(Group.from_dict, payload)
        created = await self.service.create_group(group)
        return created.to_dict()

    async def replace(self, group_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        group = parse_resource(Group.from_dict, payload)
        updated = await self.service.update_group(group_id, group)
        return updated.to_dict()

    async def patch(self, group_id: str, payload: dict[str, Any]) -> None:
        await self.service.patch_group(group_id, payload)

    async def delete(self, group_id: str) -> None:
        await self.service.delete_group(group_id)


def _excludes_members(params: dict[str, Any]) -> bool:
    excluded = str(params.get("excludedAttributes", "")).lower().split(",")
    prefix = f"{SchemaUri.GROUP.value}:".lower()
    return "members" in {name.strip().removeprefix(prefix) for name in excluded}


__all__ = ["GroupsEndpoint"]
