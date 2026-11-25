# Organizations

An organization is a unit people belong to: an agency, a customer's workspace, a press organization. It has members and owners, roles are given in it and on what it holds, and people are invited to it.

Three facts are kept apart:

- **A membership** says who belongs. It gives nothing by itself.
- **A role** says who may do what: in the organization, or on one of your resources ([scopes](authorization.md#scopes)). Someone may hold one without belonging, as a guest does.
- **What belongs to an organization** is in your own tables. NeoZen knows a resource by its type and its id, nothing else. Ids are text: `str(project.id)` if yours are numbers or UUIDs.

An account is global: one person has one, and belongs to as many organizations as needed.

## Setting Up

```python
from collections.abc import Collection

from neozen.core.authz import Scope, organization, resource
from neozen.storage.sqlalchemy import organization_service


async def resources_in(
    organization_id: str, held: Collection[Scope]
) -> Collection[Scope]:
    """Which of these resources belong to the organization?"""
    # `int(scope.id)` if your ids are numbers: the database compares them.
    ids = [scope.id for scope in held if scope.resource_type == "project"]
    async with session_factory() as db:
        its = await db.scalars(
            select(Project.id).where(
                Project.id.in_(ids), Project.organization_id == organization_id
            )
        )
        return [resource("project", str(project_id)) for project_id in its]


# On the request's session: commit when the request succeeds.
organizations = organization_service(session, resources_in=resources_in)
```

`resources_in` is asked when a membership ends, about the resources the person holds a role on, however many the organization has. This one opens a session, so the console can use it too; it doesn't see a project made or moved in the same transaction. In a request that does both, ask on the request's session. If you give no role on resources, pass `no_resources` (`neozen.core.organizations`).

Once, at startup, make sure of the built-in roles, and say what owners may do in your application:

```python
await organizations.roles.ensure_builtin_roles(owner_permissions=["project:*"])
await organizations.roles.create_role(
    "editor", ["project:read", "project:write", "access:grant", "access:revoke"]
)
await organizations.roles.create_role("viewer", ["project:read"])
```

`organization:owner` is NeoZen's: it has `organization:*`, `member:*` and `access:*`, and what you add. `ensure_builtin_roles` adds what it misses and removes nothing.

## Members and Owners

```python
agency = await organizations.create("Agency", "agency", owner_id=ann.id)

await organizations.add_member(agency.id, bob.id, actor_id=ann.id, roles=["editor"])
await organizations.add_owner(agency.id, eve.id, actor_id=ann.id)

await organizations.members(agency.id)
await organizations.owners(agency.id)  # ids
await organizations.organizations_of(bob.id)

await organizations.remove_member(agency.id, bob.id, actor_id=bob.id)  # Bob leaves
```

`actor_id` is who asks, and is checked. Your application itself is `APPLICATION`, from `neozen.core.organizations`: no permission is asked of it. `None`, which a view that has no signed-in user passes, raises `TypeError`. Who may create an organization is yours to decide: `create` checks nothing.

| To | One needs |
|---|---|
| Add or invite a member | `member:invite` in the organization |
| Remove a member | `member:remove` in the organization; to remove an owner, to be one; nothing to leave |
| Give or take a role in the organization | `member:invite` or `member:remove` there, and to hold every permission of the role there |
| Give or take a role on a resource | `access:grant` or `access:revoke` on it or in its organization, and to hold every permission of the role there |
| Make or unmake an owner | to be an owner (your policies are asked about `organization:own`) |
| Delete the organization | `organization:delete` |

What someone holds until a date, they may take from others, and not give: they could make it permanent for themselves. An owner needn't hold a role's permissions to give it, and may give any role but the built-in ones: accept only those you mean for organizations, not whatever name a form sends. Built-in roles (`superuser`, `admin`, `user`) are given nowhere but globally.

**An organization keeps an active owner**: the last one can't leave, be removed, or be unmade. Deleting or disabling an account isn't refused, and may leave an organization without one. The [admin console](admin-console.md) lists those, and an administrator appoints an owner there.

**Leaving takes the access with it.** When a membership ends, whatever ends it, the roles the person holds in the organization go, and on its resources, those given before they joined included. So whoever may both add and remove members may take a guest's roles. The organization's pending invitations to their address go too. If `resources_in` fails, nothing is removed.

## Checking

```python
project = await session.get_one(Project, project_id)

await organizations.authorization.require_permission(
    ann.id,
    "project:write",
    scopes=[
        resource("project", str(project.id)),
        organization(project.organization_id),
    ],
)
```

!!! danger "The organization comes from the project's row"
    An organization id read from the URL or a form lets a member of one organization name another one's project.

Global roles count too: a `superuser` (`*:*`) passes this check in every organization. If your administrators shouldn't reach everyone's data, give them a role of your own, without `*:*`.

To list what someone may reach, use [`scopes_granting`](authorization.md#listing-what-someone-may-reach).

## Roles on Resources, and Guests

```python
scope = resource("project", str(project.id))
within = [scope, organization(project.organization_id)]

await organizations.grant(scope, client.id, "viewer", actor_id=bob.id, within=within)
await organizations.revoke(scope, client.id, "viewer", actor_id=bob.id, within=within)
```

`within` is the scopes a check on the resource takes, again from its row. `access:grant` is apart from `member:invite`: an editor may share one project with a client, and add no member.

**When you delete a resource**, call `revoke_in`: it takes every role given on it, guests' included. An id used again would otherwise inherit them.

```python
await organizations.revoke_in(resource("project", str(project.id)))
await session.delete(project)
```

**When a resource moves to another organization**, the roles given on it stay, and leaving the first one no longer takes them away. Show who holds one before the move, and revoke what shouldn't stay. Withdraw what is pending, as the inviter's organization no longer holds it:

```python
await organizations.withdraw_in(resource("project", str(project.id)))
```

## Invitations

```python
from neozen.core.groups import InvitationConfig
from neozen.core.organizations import Grant
from neozen.storage.sqlalchemy import invitation_service

invitations = invitation_service(session, InvitationConfig(), TOKEN_KEY, organizations)

# A member.
invitation, token = await invitations.create_invitation(
    "new@agency.example",
    invited_by=ann.id,
    organization_id=agency.id,
    as_member=True,
    grants=[Grant("editor", organization(agency.id))],
)

# A guest, on one project.
invitation, token = await invitations.create_invitation(
    "marketing@client.example",
    invited_by=bob.id,
    organization_id=project.organization_id,
    grants=[Grant("viewer", resource("project", str(project.id)))],
)

# Later, when the link is opened.
await invitations.accept(token, subject_id=subject.id)
```

- **The inviter must be allowed** to give it all, when they invite and when it is accepted. Otherwise `accept` revokes the invitation and raises `InvitationNotAllowedError`: someone removed or demoted doesn't come back through an invitation sent earlier. **Commit then too**: if a failed request rolls back, the invitation is pending again. An expired one likewise.
- **The email must match**, and be verified. Opening the link proves the address, so an application that makes the account from it marks the address verified first. `any_email=True` accepts another, and then leaving doesn't find the pending invitations sent there. A disabled account accepts none.
- **An owner can't be invited**: invite a member, then `add_owner`.
- **Asked again for the same thing**, the pending invitation is renewed: another link and expiry, and the roles asked now. Asked for something else, or by someone who couldn't send the pending one, it is another invitation.
- `list_pending_for_organization(organization_id)` and `grants_of(invitation)` make a page of them; `revoke_invitation(id, actor_id=ann.id)` takes one back, for whoever may send it. If it is being renewed meanwhile, the renewed one is taken back, if they may send that one. Without `actor_id` it is your application's, and checks nothing: an id from a form may be another organization's.

`invited_by=APPLICATION` is your application itself, which is always allowed.

## Your Own Tenants Table

NeoZen's `organizations` table isn't required. You may keep yours and:

- link it to `organizations` by an `organization_id`, for its billing columns and settings, and use everything above;
- or scope roles to its ids (`organization(str(tenant.id))`), and use [scopes](authorization.md#scopes) without `OrganizationService`. Members, the last owner and invitations are then yours.

Filtering your queries stays with you either way: NeoZen says who may do what, and never looks at the rows.

## The Admin Console

Give the console the same `resources_in`: without it, it can't end the membership of someone who holds roles on resources, nor delete such an organization.

```python
from neozen.admin import AdminConfig, create_admin_app

console = create_admin_app(
    AdminConfig(db_url=DATABASE_URL, secret_key=SECRET_KEY, resources_in=resources_in)
)
```

## Transactions

On a session you share with NeoZen, creating a project and giving its first role is one transaction. A change first locks the organization, so that two at once (two owners leaving) can't each miss the other: keep it short, and commit.
