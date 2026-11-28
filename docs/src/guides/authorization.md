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

`require_permission` takes `scopes` too. The decorators (`roles_required`, `permissions_required`) read global roles only: a check within an organization needs the resource, so it belongs in the handler.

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

Policies aren't applied, as they look at one resource at a time: if yours deny, check each row you show.

### Teams, and Resources Without a Type

`scope_type=` and `scope_id=` give one scope, instead of `scope=` or `scopes=`: `ScopeType.TEAM`, or a resource without a type. Neither goes without the other: `assign_role(scope_id=...)` alone would be a global role, and is refused. A role on a resource without a type counts where the check gives none, and nowhere else.

`ScopeType.TEAM` goes in 0.15, and warns when it is given or checked: use an organization, or a resource with its type. Your own migration converts the assignments, an update of their `scope_type` (and `resource_type`), as only you know what their ids are. 0.15's migration stops while any remain.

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

### Flask

```python
def require_permission(permission_str):
    def decorator(f):
        @wraps(f)
        @login_required
        def wrapper(*args, **kwargs):
            if not current_user.has_role("admin"):  # simplified check
                abort(403)
            return f(*args, **kwargs)

        return wrapper

    return decorator


@app.route("/admin/users")
@require_permission("user:read")
def admin_users(): ...
```

### Litestar

```python
def require_role(role_name: str):
    async def guard(connection, _):
        user = await get_current_user(connection)
        roles = await get_subject_roles(session_factory, user.id)
        if role_name not in roles:
            raise NotAuthorizedException("Insufficient permissions")

    return guard


@get("/admin/users", guards=[login_required(), require_role("admin")])
async def admin_users(request: Request) -> Response: ...
```
