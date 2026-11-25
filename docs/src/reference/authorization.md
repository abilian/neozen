# Authorization Reference

**Module**: `neozen.core.authz`

## Permission

```python
from neozen.core.authz.models import Permission

perm = Permission.parse("user:read")
perm = Permission.parse("document:write:own")
wildcard = Permission.parse("*:*")
```

| Attribute | Type | Description |
|-----------|------|-------------|
| `resource` | str | Resource type (e.g., `user`, `document`) |
| `action` | str | Action (e.g., `read`, `write`, `delete`) |
| `scope` | str \| None | Optional scope (e.g., `own`, `team`) |

### Methods

| Method | Description |
|--------|-------------|
| `Permission.parse(s)` | Parse `resource:action[:scope]` string |
| `perm.matches(other)` | Check if this permission grants `other` |

Wildcards: `*:*` matches everything. `user:*` matches any user action.

## Role

```python
from neozen.core.authz.models import Role

role = Role(
    id="role_editor",
    name="editor",
    permissions=frozenset(["document:read", "document:write"]),
)
```

| Attribute | Type | Description |
|-----------|------|-------------|
| `id` | str | Unique identifier |
| `name` | str | Role name |
| `description` | str | Human-readable description |
| `permissions` | frozenset[str] | Granted permissions |
| `is_system` | bool | System role (cannot be deleted) |

### Built-in Roles

| Name | Permissions |
|------|-------------|
| `superuser` | `*:*` |
| `admin` | `user:*`, `role:*`, `client:*` |
| `user` | `user:read:own`, `user:update:own` |
| `organization:owner` | `organization:*`, `member:*`, `access:*`, and what your application adds |

## RoleAssignment

```python
from neozen.core.authz.models import RoleAssignment, ScopeType

assignment = RoleAssignment(
    id="ra_1",
    subject_id="user_123",
    role_id="role_admin",
    scope_type=ScopeType.GLOBAL,
    granted_by="user_000",
    expires_at=None,
)
```

| Attribute | Type | Description |
|-----------|------|-------------|
| `id` | str | Unique identifier |
| `subject_id` | str | Subject receiving the role |
| `role_id` | str | Role being assigned |
| `scope_type` | ScopeType | GLOBAL, ORGANIZATION, RESOURCE or TEAM |
| `scope_id` | str \| None | Scope identifier (organization, resource or team ID) |
| `resource_type` | str \| None | Kind of resource, if scoped to one |
| `granted_by` | str \| None | Who granted the role |
| `granted_at` | datetime | When granted |
| `expires_at` | datetime \| None | Expiration (None = permanent) |

### ScopeType

| Value | Description |
|-------|-------------|
| `GLOBAL` | Applies everywhere |
| `ORGANIZATION` | Scoped to an organization |
| `TEAM` | Scoped to a team |
| `RESOURCE` | Scoped to a specific resource |

## Scope

Where a role applies, when it isn't everywhere ([guide](../guides/authorization.md#scopes)).

```python
from neozen.core.authz import organization, resource

organization(agency.id)
resource("project", str(project.id))
```

Both give a `Scope`, with a `type`, an `id` (text) and a `resource_type`.

## RoleService

`role_service(session)`, from `neozen.storage.sqlalchemy`, builds one on your session: commit when the request succeeds.

| Method | Description |
|--------|-------------|
| `create_role(name, permissions)` | Create a role |
| `assign_role(subject_id, role_name, *, scope, expires_at, granted_by)` | Give a role, everywhere without a scope; renews one already held there |
| `revoke_role(subject_id, role_name, *, scope)` | Take it back |
| `roles_applying(subject_id, scopes)` | The subject's global roles, and those in any of the scopes |
| `scopes_granting(subject_id, permission, *, resource_type)` | Where the subject's roles give a permission: `everywhere`, `organizations`, `resources` |
| `ensure_builtin_roles(*, owner_permissions)` | Create the built-in roles that are missing, and add to the permissions of `organization:owner` |

## AuthorizationService

| Method | Description |
|--------|-------------|
| `has_permission(subject_id, permission, *, scopes, resource)` | A policy decides first, if one allows or denies. Otherwise, whether the subject's global roles, or those in any of the scopes, give the permission |
| `require_permission(subject_id, permission, *, scopes, resource)` | The same, raising `PermissionDenied` |

## RoleServiceFactory

Global roles, each call in a session of its own.


```python
from neozen.storage.sqlalchemy import RoleServiceFactory, get_subject_roles

role_service = RoleServiceFactory(session_factory)

await role_service.assign_role("user_123", "admin")
await role_service.revoke_role("user_123", "admin")

roles = await get_subject_roles(session_factory, "user_123")
# ["admin", "user"]
```
