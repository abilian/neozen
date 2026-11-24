"""Admin console organization management."""

from __future__ import annotations

from litestar import Request, Response, get, post
from litestar.di import NamedDependency
from litestar.params import FromPath

from neozen.admin.auth import (
    current_admin,
    get_current_admin,
    require_power_over_group,
    require_power_over_member,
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
from neozen.core.authz.models import OWNER_ROLE

# -----------------------------------------------------------------------------
# Organization Management
# -----------------------------------------------------------------------------


@get("/organizations")
async def list_organizations(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """List all organizations."""
    search = request.query_params.get("search")
    organizations = await service.list_organizations(search=search)
    return render_template(
        request,
        "organizations/list.html",
        {
            "organizations": organizations,
            "search": search,
            "without_owner": await service.organizations_without_owner(),
        },
    )


@get("/organizations/create", sync_to_thread=False)
def create_organization_form(request: Request) -> Response:
    """Show create organization form."""
    return render_template(request, "organizations/create.html", {})


@post("/organizations/create")
async def create_organization(
    request: Request, service: NamedDependency[AdminService]
) -> Response:
    """Create a new organization."""
    form_data = await request.form()
    name = form_data.get("name", "").strip()
    slug = form_data.get("slug", "").strip()
    domain = form_data.get("domain", "").strip() or None
    plan = form_data.get("plan", "free").strip()

    if not name or not slug:
        flash(request, "Name and slug are required.", "error")
        return redirect(request, "/organizations/create")

    try:
        org = await service.create_organization(
            name=name, slug=slug, domain=domain, plan=plan
        )
        await commit_audited(request, service, organization_id=org.id, slug=slug)
        flash(request, f"Organization '{name}' created successfully.", "success")
        return redirect(request, f"/organizations/{org.id}")
    except ADMIN_ERRORS as e:
        flash(request, f"Error creating organization: {describe_error(e)}", "error")
        return redirect(request, "/organizations/create")


@get("/organizations/{org_id:str}")
async def organization_detail(
    request: Request, service: NamedDependency[AdminService], org_id: FromPath[str]
) -> Response:
    """View organization details."""
    try:
        org = await service.get_organization(org_id)
        # Get groups for this organization
        all_groups = await service.list_groups()
        org_groups = [g for g in all_groups if g.organization_id == org_id]
        people = await service.organization_people(org_id)
        members = [p for p in people if p.is_member]

        return render_template(
            request,
            "organizations/detail.html",
            {
                "organization": org,
                "groups": org_groups,
                "members": members,
                "guests": [p for p in people if not p.is_member],
                "owner_role": OWNER_ROLE,
                "without_owner": org_id in await service.organizations_without_owner(),
                "all_users": await service.list_subjects(limit=100),
            },
        )
    except ADMIN_ERRORS:
        flash(request, f"Organization not found: {org_id}", "error")
        return redirect(request, "/organizations")


@post("/organizations/{org_id:str}/update")
async def update_organization(
    request: Request, service: NamedDependency[AdminService], org_id: FromPath[str]
) -> Response:
    """Update an organization."""
    form_data = await request.form()
    name = form_data.get("name", "").strip() or None
    domain = form_data.get("domain", "").strip()  # empty: cleared
    plan = form_data.get("plan", "").strip() or None
    is_active = form_data.get("is_active") == "on"

    try:
        await service.update_organization(
            org_id, name=name, domain=domain, plan=plan, is_active=is_active
        )
        await commit_audited(request, service)
        flash(request, "Organization updated successfully.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error updating organization: {describe_error(e)}", "error")
    return redirect(request, f"/organizations/{org_id}")


@post("/organizations/{org_id:str}/delete")
async def delete_organization(
    request: Request, service: NamedDependency[AdminService], org_id: FromPath[str]
) -> Response:
    """Delete an organization, with its groups and the roles in it: only if
    the admin may delete each of them."""
    admin = get_current_admin(request)
    for group in await service.list_groups(organization_id=org_id):
        await require_power_over_group(service, admin, group.id)
    people = await service.organization_people(org_id)
    for role_name in {role for person in people for role in person.roles}:
        await require_power_to_grant(service, admin, role_name)
    try:
        await service.delete_organization(org_id)
        await commit_audited(request, service)
        flash(request, "Organization deleted successfully.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error deleting organization: {describe_error(e)}", "error")
    return redirect(request, "/organizations")


@post("/organizations/{org_id:str}/members/add")
async def add_organization_member(
    request: Request, service: NamedDependency[AdminService], org_id: FromPath[str]
) -> Response:
    """Make someone a member, without a role."""
    form_data = await request.form()
    subject_id = form_data.get("subject_id", "").strip()

    if not subject_id:
        flash(request, "User is required.", "error")
        return redirect(request, f"/organizations/{org_id}")

    try:
        await service.get_subject(subject_id)
        await service.organization_service.add_member(org_id, subject_id, actor_id=None)
        await commit_audited(request, service, subject_id=subject_id)
        flash(request, "Member added successfully.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error adding member: {describe_error(e)}", "error")
    return redirect(request, f"/organizations/{org_id}")


@post("/organizations/{org_id:str}/members/{subject_id:str}/remove")
async def remove_organization_member(
    request: Request,
    service: NamedDependency[AdminService],
    org_id: FromPath[str],
    subject_id: FromPath[str],
) -> Response:
    """End a membership, with its roles: only if the admin may grant them."""
    try:
        await require_power_over_member(
            service, get_current_admin(request), org_id, subject_id
        )
        await service.organization_service.remove_member(
            org_id, subject_id, actor_id=None
        )
        await commit_audited(request, service, subject_id=subject_id)
        flash(request, "Member removed successfully.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error removing member: {describe_error(e)}", "error")
    return redirect(request, f"/organizations/{org_id}")


@post("/organizations/{org_id:str}/owners/{subject_id:str}/add")
async def add_organization_owner(
    request: Request,
    service: NamedDependency[AdminService],
    org_id: FromPath[str],
    subject_id: FromPath[str],
) -> Response:
    """Appoint an owner: only if the admin holds what owners do."""
    await require_power_to_grant(service, current_admin(request), OWNER_ROLE)
    try:
        await service.get_subject(subject_id)
        await service.organization_service.add_owner(org_id, subject_id, actor_id=None)
        await commit_audited(request, service, subject_id=subject_id)
        flash(request, "Owner added successfully.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error adding owner: {describe_error(e)}", "error")
    return redirect(request, f"/organizations/{org_id}")


@post("/organizations/{org_id:str}/owners/{subject_id:str}/remove")
async def remove_organization_owner(
    request: Request,
    service: NamedDependency[AdminService],
    org_id: FromPath[str],
    subject_id: FromPath[str],
) -> Response:
    """Make an owner a member like others."""
    await require_power_to_grant(service, current_admin(request), OWNER_ROLE)
    try:
        await service.organization_service.remove_owner(
            org_id, subject_id, actor_id=None
        )
        await commit_audited(request, service, subject_id=subject_id)
        flash(request, "Owner removed successfully.", "success")
    except ADMIN_ERRORS as e:
        flash(request, f"Error removing owner: {describe_error(e)}", "error")
    return redirect(request, f"/organizations/{org_id}")
