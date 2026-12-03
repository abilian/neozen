# Authorization (RBAC)

NeoZen provides role-based access control with permissions, scoped role assignments, and policy-based authorization.

## Core Concepts

### Permissions

Permissions use the format `resource:action` or `resource:action:scope`:

```python
from neozen.core.authz.models import Permission

perm = Permission.parse("user:read")
perm = Permission.parse("document:write:own")
wildcard = Permission.parse("*:*")  # superuser

# Check if one permission matches another
assert Permission.parse("user:read").matches(Permission.parse("user:read"))
assert Permission.parse("*:*").matches(Permission.parse("user:read"))
```

### Roles

Roles are named collections of permissions:

```python
from neozen.core.authz.models import Role

admin_role = Role(
    id="role_admin",
    name="admin",
    permissions=frozenset(["user:read", "user:write", "role:manage"]),
    is_system=True,
)

assert admin_role.has_permission("user:read")
```

### Built-in Roles

NeoZen provides four system roles:

| Role | Permissions | Description |
|------|-------------|-------------|
| `superuser` | `*:*` | Full access to everything |
| `admin` | `user:*`, `role:*`, `client:*` | Manage users, roles, OAuth clients |
| `user` | `user:read:own`, `user:update:own` | Basic authenticated user |
| `organization:owner` | `organization:*`, `member:*`, `access:*`, and what your application adds | Owner of an [organization](organizations.md), given and taken by `OrganizationService` alone |

### Role Assignments

A role applies everywhere (global), or within a scope: an organization, or one of your resources ([below](#scopes)).

!!! note "Roles of groups"
    A role given to a group counts for its members, as their own does, in the scope it was given: every check below reads both. A group can't hold `superuser`, `admin`, `organization:owner` or a role granting `*:*`, and what someone holds through a group isn't theirs to give on. See [Roles of a Group](groups.md#roles-of-a-group).

```python
from neozen.core.authz.models import RoleAssignment, ScopeType

# Global assignment
assignment = RoleAssignment(
    id="ra_1",
    subject_id="user_123",
    role_id="role_admin",
    scope_type=ScopeType.GLOBAL,
)

# In an organization
assignment = RoleAssignment(
    id="ra_2",
    subject_id="user_456",
    role_id="role_editor",
    scope_type=ScopeType.ORGANIZATION,
    scope_id="org_agency",
)

# Time-limited assignment
from datetime import datetime, timedelta, UTC

assignment = RoleAssignment(
    id="ra_3",
    subject_id="user_789",
    role_id="role_admin",
    scope_type=ScopeType.GLOBAL,
    expires_at=datetime.now(UTC) + timedelta(days=30),
)
```

## Scopes

```python
from neozen.core.authz import organization, resource

await roles.assign_role(ann.id, "editor", scope=organization(agency.id))
await roles.assign_role(bob.id, "viewer", scope=resource("project", str(project.id)))
```

- **An organization** is its id. NeoZen's `organizations` table isn't required: an application with a tenants table of its own may use its ids.
- **A resource** is the application's: NeoZen knows its type, a name you choose, and its id, as text: `str(project.id)` if yours are numbers or UUIDs. A role on the project 42 is none on the document 42.
- A role is held once in a scope: assigning it again renews it, with the new expiry.
- The built-in roles `superuser`, `admin` and `user` are refused in an organization.

A check says which scopes apply: global roles count, and those in any of them.

```python
allowed = await authorization.has_permission(
    subject_id,
    "project:read",
    scopes=[
        resource("project", str(project.id)),
        organization(project.organization_id),
    ],
)
```

!!! danger "The organization comes from the resource's row"
    Load the project, then take its `organization_id`. An organization id read from the URL or a form lets a member of one organization name another one's project.

`require_permission` takes `scopes` too. The decorators (`roles_required`, `permissions_required`) read global roles only, and ask the same policies (below): a check within an organization needs the resource, so it belongs in the handler.

### Scopes From the Resource

Listing the scopes at each call site lets one forget the organization. Declare once, per class, where a row's scopes are:

```python
authorization = AuthorizationService(
    roles,
    scopes_of={
        Issue: lambda issue: [
            resource("issue", str(issue.id)),
            resource("project", str(issue.project_id)),
            organization(str(issue.organization_id)),
        ],
    },
)

await authorization.has_permission(subject_id, "issue:close", resource=issue)
```

A committer on the project may then close the project's issues. The function reads the row's columns and queries nothing; a subclass inherits the declaration. The call's own `scopes=` overrides it.

### Listing What Someone May Reach

An overview needs every project someone may read, without a check per project:

```python
granted = await roles.scopes_granting(
    subject_id, "project:read", resource_type="project"
)

query = select(Project)
if not granted.everywhere:
    query = query.where(
        or_(
            Project.organization_id.in_(granted.organizations),
            Project.id.in_(granted.resources),
        )
    )
```

The ids are text: if yours are numbers, `[int(i) for i in granted.resources]`.

`permitted` builds that clause from the roles and the owner policies that check one row, so the list and the check can't drift apart:

```python
from neozen.storage.sqlalchemy import permitted

where = permitted(
    await roles.held_roles(subject_id),
    authorization.policy_chain.policies,
    subject_id,
    "issue:read",
    Issue,
    organization=Issue.organization_id,
    resources={"issue": Issue.id, "project": Issue.project_id},
)
issues = await session.scalars(select(Issue).where(or_(where, Issue.public)))
```

It converts the ids to the columns' types. A policy of yours has no SQL form: `permitted` raises, unless you pass `checked_after=True` and check each row you show.

### Resources Without a Type

`scope_type=` and `scope_id=` give one scope, instead of `scope=` or `scopes=`: a resource without a type, or an organization. Neither goes without the other: `assign_role(scope_id=...)` alone would be a global role, and is refused. A role on a resource without a type counts where the check gives none, and nowhere else.

0.15 removed `ScopeType.TEAM`, and its upgrade stops while assignments in a team scope remain: convert them first, an update of their `scope_type` (and `resource_type`), as only you know what their ids are.

## Policies and Decisions

A policy answers ALLOW, DENY or ABSTAIN for a subject, an action and a resource. Every policy is asked: any DENY wins over every role and policy; otherwise an ALLOW, from a policy or a role, grants it. The order in which they were added changes nothing.

`OwnerPolicy` allows the subject an attribute names: one for the author, one for the assignee.

```python
authorization = AuthorizationService(
    roles,
    policies=[
        OwnerPolicy(owner_attribute="author_id", allowed_actions={"issue:*"}),
        OwnerPolicy(owner_attribute="assignee_id", allowed_actions={"issue:read"}),
    ],
)
```

`decide` returns the reasons with the answer:

```python
decision = await authorization.decide(subject_id, "repo:push", resource=repo)
str(decision)
# "repo:push allowed: role committer on project 42 through group packagers"
```

`require_permission` raises `PermissionDenied` with the `decision`, so an error page can say what is missing, or which policy refused.

`ANONYMOUS` stands for a visitor who isn't signed in and holds no role. A policy may allow them ("anyone reads a public project").

The decision itself is a pure function, `decide(held, policies, subject_id, permission, resource)`, sync. An application whose roles live in its own tables builds `HeldRole` values and calls it from a git hook or a command, without NeoZen's storage.

## Testing Your Rules

```python
from neozen.core.authz.testing import disagreements, ungranted
from neozen.ext.litestar import permissions_asked


def test_every_permission_asked_is_granted():
    assert ungranted(permissions_asked(app), roles) == set()  # catches "project:raed"


def test_the_issue_list_agrees_with_the_check(db):
    found = {s: {i.id for i in list_issues(db, s)} for s in SUBJECTS}
    assert (
        disagreements(SUBJECTS, ISSUES, can_read, found.__getitem__, key=lambda i: i.id)
        == []
    )
```

Cover each case of the rule in `SUBJECTS` and `ISSUES`: owner, member, outsider, `ANONYMOUS`; private and public.

## Using the Role Service

```python
from neozen.storage.sqlalchemy import RoleServiceFactory

role_service = RoleServiceFactory(session_factory)

# Assign a role
await role_service.assign_role("user_123", "admin")

# Check roles
roles = await get_subject_roles(session_factory, "user_123")
# ["admin", "user"]
```

## Route Protection

`permissions_required` decides as `has_permission` does, from the signed-in subject's global roles and the extension's `policies=`; `roles_required` checks the role names.

### Flask

```python
neozen = NeoZen(app, session_service=sessions, role_service=roles, policies=[Blocked()])


@app.route("/admin/users")
@permissions_required("user:read")
def admin_users(): ...
```

### Litestar

```python
config = NeoZenConfig(..., role_service=roles, policies=[Blocked()])


@get("/admin/users", guards=[permissions_required("user:read")])
async def admin_users() -> Template: ...
```

Starlette's `NeoZenBackend` takes `policies=` as well.
