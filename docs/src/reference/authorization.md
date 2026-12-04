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
| `permissions` | frozenset[str] | Granted permissions, those of the roles it includes too |
| `is_system` | bool | System role (cannot be deleted) |
| `includes` | frozenset[str] | The roles it includes, transitively |
| `names` | frozenset[str] | The role's name and those of the roles it includes: what `roles_required` reads |

`expand_roles(declared)` takes each role's own permissions and included names, and gives what each holds: a pure function, for roles kept elsewhere than in `RoleService`.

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
| `scope_type` | ScopeType | GLOBAL, ORGANIZATION or RESOURCE |
| `scope_id` | str \| None | Scope identifier (organization or resource ID) |
| `resource_type` | str \| None | Kind of resource, if scoped to one |
| `granted_by` | str \| None | Who granted the role |
| `granted_at` | datetime | When granted |
| `expires_at` | datetime \| None | Expiration (None = permanent) |

### ScopeType

| Value | Description |
|-------|-------------|
| `GLOBAL` | Applies everywhere |
| `ORGANIZATION` | Scoped to an organization |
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
| `create_role(name, permissions, *, description, includes)` | Create a role; it holds what the roles it `includes` hold |
| `update_role(name, *, permissions, description, includes)` | Change a role's own permissions or included roles; the roles that include it follow |
| `delete_role(name)` | Delete a role; `RoleIncluded` while another includes it |
| `assign_role(subject_id, role_name, *, scope, expires_at, granted_by)` | Give a role, everywhere without a scope; renews one already held there |
| `revoke_role(subject_id, role_name, *, scope)` | Take it back |
| `roles_applying(subject_id, scopes)` | The subject's global roles, and those in any of the scopes |
| `held_applying(subject_id, scopes)` | The same, as `HeldRole` values: each with the scope and the group it comes through, as `decide` reads them |
| `held_roles(subject_id)` | Every role in force the subject holds, wherever it applies: for a list's filter (`permitted`) |
| `scopes_granting(subject_id, permission, *, resource_type)` | Where the subject's roles grant a permission: `everywhere`, `organizations`, `resources` |
| `ensure_builtin_roles(*, owner_permissions)` | Create the built-in roles that are missing, and add to the permissions of `organization:owner` |

## AuthorizationService

| Method | Description |
|--------|-------------|
| `AuthorizationService(role_service, *, policies, default_deny, scopes_of)` | `scopes_of` maps a resource class to a function giving the scopes of one row |
| `has_permission(subject_id, permission, *, scopes, resource, token)` | Any policy that denies wins; otherwise a policy that allows, or a role among the global ones and those in the scopes. Without `scopes`, those `scopes_of` gives the resource. `subject_id` may be `ANONYMOUS`, who holds no role. With an API token's `TokenGrant`, the token's scopes must grant the permission, and a bound token is refused unless the scopes include its place |
| `decide(...)` | The same arguments, returning the `Decision` |
| `require_permission(subject_id, permission, *, scopes, resource, token)` | The same, raising `PermissionDenied`, whose `decision` says why |

## Decisions

`neozen.core.authz`:

| Name | Description |
|------|-------------|
| `decide(held, policies, subject_id, permission, resource=None, context=None, *, default_deny=True, token=None, scopes=())` | Pure and sync: the `Decision` over the roles held (`HeldRole`) and the policies. Every policy is asked; their order changes nothing. `scopes` are where the action happens, for a bound token |
| `TokenGrant(scopes, bound=None)` | What an API token may be used for: the scopes shaped as permissions, within the place it is bound to. An action elsewhere, or in no place, is refused; in the place, only global roles and those held there count. `token_grant(token)` in `neozen.core.api_tokens` builds one |
| `Decision(allowed, permission, reasons)` | `reasons`: the policies that denied; or the policies that allowed and the roles that grant it; or the default. `denied_by_policy`, `refused_by_token`; `str()` reads "repo:push allowed: role committer on project 42 through group packagers" |
| `Reason(kind, name, scope, group_id)` | `kind` is `ReasonKind.POLICY`, `ROLE`, `TOKEN` or `DEFAULT`. A policy is named by the `name` property (`NamedPolicy`), or else by the class |
| `HeldRole(role, scope_type=GLOBAL, scope_id=None, resource_type=None, expires_at=None, group_id=None)` | A role held, where, until when, and through which group |
| `in_scopes(held, scopes)` | The roles that apply in the scopes: the global ones and those given in one |
| `granting(held, permission, resource_type=None)` | `GrantedScopes`: where the roles grant the permission |
| `ANONYMOUS` | Who asks when no one is signed in (`Anonymous.VISITOR`; `Principal = str \| Anonymous`) |
| `OwnerPolicy(*, owner_attribute="owner_id", allowed_actions=None)` | Allows the subject the attribute names, compared as text; `allowed_actions` are permissions, with wildcards. Abstains for `ANONYMOUS` |

`neozen.storage.sqlalchemy.permitted(held, policies, subject_id, permission, model, *, organization, resources, checked_after=False, token=None)` is a list's `WHERE` clause from the same roles and owner policies. Another policy raises `ValueError`, unless `checked_after=True` says each row shown is checked. With a `TokenGrant`, no row unless the token's scopes grant the permission, and for a bound token the rows of its place only, which needs the column of that place.

`neozen.core.authz.testing`: `disagreements(subjects, rows, check, listed, key)` gives the rows a list and a check answer differently about; `ungranted(permissions, roles)` lists the permissions that no role grants. `neozen.ext.litestar.permissions_asked(app)` gives the permissions an app's guards ask for.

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
