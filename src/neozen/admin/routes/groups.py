"""Admin console group management."""

from __future__ import annotations

from datetime import UTC, datetime

from litestar import Request, Response, get, post
from litestar.di import NamedDependency
from litestar.params import FromPath

from neozen.admin.auth import (
    current_admin,
    get_current_admin,
    require_power_over_group,
    require_power_to_grant,
)
from neozen.admin.services import AdminService
from neozen.admin.web import (
    ADMIN_ERRORS,
    commit_audited,
    describe_error,
    flash,
    redirect,
    render_template,
)
from neozen.core.authz.models import ScopeType
from neozen.core.utils import ensure_utc

# -----------------------------------------------------------------------------
# Group Management
# -----------------------------------------------------------------------------


@get("/groups")
async def list_groups(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """List all groups."""
    search = request.query_params.get("search")
    groups = await service.list_groups(search=search)
    return render_template(
        request, "groups/list.html", {"groups": groups, "search": search}
    )


@get("/groups/create")
async def create_group_form(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """Show create group form."""
    organizations = await service.list_organizations()
    return render_template(
        request, "groups/create.html", {"organizations": organizations}
    )


@post("/groups/create")
async def create_group(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """Create a new group."""
    form_data = await request.form()
    name = form_data.get("name", "").strip()
    description = form_data.get("description", "").strip()
    organization_id = form_data.get("organization_id", "").strip() or None

    if not name:
        flash(request, "Group name is required.", "error")
        return redirect(request, "/groups/create")

    try:
        group = await service.create_group(
            name=name, description=description, organization_id=organization_id
        )
        await commit_audited(request, service, group_id=group.id, name=name)
        flash(request, f"Group '{name}' created successfully.", "success")
        return redirect(request, f"/groups/{group.id}")
    except ADMIN_ERRORS as e:
        flash(request, f"Error creating group: {describe_error(e)}", "error")
        return redirect(request, "/groups/create")


@get("/groups/{group_id:str}")
async def group_detail(
    request: Request, service: NamedDependency[AdminService], group_id: FromPath[str]
) -> Response:
    """View group details."""
    tab = request.query_params.get("tab", "members")
    try:
        group = await service.get_group(group_id)
    except ADMIN_ERRORS:
        flash(request, f"Group not found: {group_id}", "error")
        return redirect(request, "/groups")
    members = await service.get_group_members(group_id)
    now = datetime.now(UTC)
    assignments = [
        (
            given,
            role,
            given.expires_at is not None and ensure_utc(given.expires_at) <= now,
        )
        for given, role in await service.get_group_role_assignments(group_id)
    ]
    return render_template(
        request,
        "groups/detail.html",
        {
            "group": group,
            "organization": group.organization_id
            and await service.get_organization(group.organization_id),
            "members": members,
            "assignments": assignments,
            # Held everywhere, in force: what "Add Role" would only renew.
            "held_names": {
                role.name
                for given, role, expired in assignments
                if given.scope_type == ScopeType.GLOBAL and not expired
            },
            # They add whom they like, and the newcomer holds the roles.
            "in_charge": list(
                {
                    subject.id: subject
                    for subject in [
                        *(s for s, role in members if role in {"owner", "admin"}),
                        *await service.get_group_keepers(group_id),
                    ]
                }.values()
            ),
            "all_roles": await service.list_roles(),
            "all_users": await service.list_subjects(limit=100),
            "active_tab": tab,
        },
    )


@post("/groups/{group_id:str}/members/add")
async def add_group_member(
    request: Request, service: NamedDependency[AdminService], group_id: FromPath[str]
) -> Response:
    """Add a member to a group."""
    form_data = await request.form()
    subject_id = form_data.get("subject_id", "").strip()
    role = form_data.get("role", "member").strip()

    if not subject_id:
        flash(request, "User is required.", "error")
        return redirect(request, f"/groups/{group_id}?tab=members")

    admin = current_admin(request)
    await require_power_over_group(service, admin, group_id)
    try:
        await service.add_group_member(
            group_id, subject_id, role=role, added_by=admin.id
        )
        await commit_audited(request, service, subject_id=subject_id, role=role)
        flash(request, "Member added successfully.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error adding member: {describe_error(e)}", "error")
    return redirect(request, f"/groups/{group_id}?tab=members")


@post("/groups/{group_id:str}/members/{subject_id:str}/remove")
async def remove_group_member(
    request: Request,
    service: NamedDependency[AdminService],
    group_id: FromPath[str],
    subject_id: FromPath[str],
) -> Response:
    """Remove a member from a group."""
    admin = get_current_admin(request)
    await require_power_over_group(service, admin, group_id, to_take=True)
    try:
        await service.remove_group_member(group_id, subject_id)
        await commit_audited(request, service)
        flash(request, "Member removed successfully.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error removing member: {describe_error(e)}", "error")
    return redirect(request, f"/groups/{group_id}?tab=members")


@post("/groups/{group_id:str}/roles/add")
async def add_group_role(
    request: Request, service: NamedDependency[AdminService], group_id: FromPath[str]
) -> Response:
    """Add a role to a group."""
    form_data = await request.form()
    role_name = form_data.get("role_name", "").strip()

    if not role_name:
        flash(request, "Role is required.", "error")
        return redirect(request, f"/groups/{group_id}?tab=roles")

    admin = current_admin(request)
    await require_power_to_grant(service, admin, role_name)
    try:
        await service.assign_role_to_group(group_id, role_name, granted_by=admin.id)
        await commit_audited(request, service, role=role_name)
        flash(request, f"Role '{role_name}' assigned to group.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error assigning role: {describe_error(e)}", "error")
    return redirect(request, f"/groups/{group_id}?tab=roles")


@post("/groups/{group_id:str}/roles/{role_name:str}/remove")
async def remove_group_role(
    request: Request,
    service: NamedDependency[AdminService],
    group_id: FromPath[str],
    role_name: FromPath[str],
) -> Response:
    """Remove a role from a group: one the admin may take."""
    admin = get_current_admin(request)
    await require_power_to_grant(service, admin, role_name, to_take=True)
    try:
        await service.remove_role_from_group(group_id, role_name)
        await commit_audited(request, service)
        flash(request, f"Role '{role_name}' removed from group.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error removing role: {describe_error(e)}", "error")
    return redirect(request, f"/groups/{group_id}?tab=roles")


@post("/groups/{group_id:str}/delete")
async def delete_group(
    request: Request, service: NamedDependency[AdminService], group_id: FromPath[str]
) -> Response:
    """Delete a group: with its roles, so only if the admin may take them."""
    admin = get_current_admin(request)
    await require_power_over_group(service, admin, group_id, to_take=True)
    try:
        await service.delete_group(group_id)
        await commit_audited(request, service)
        flash(request, "Group deleted successfully.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error deleting group: {describe_error(e)}", "error")
    return redirect(request, "/groups")
