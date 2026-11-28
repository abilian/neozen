# SCIM 2.0

NeoZen implements [SCIM 2.0][scim] (System for Cross-domain Identity Management) for enterprise identity provisioning. This lets external identity providers (Okta, Azure AD, OneLogin, etc.) automatically create, update, and deprovision users in your application.

[scim]: https://datatracker.ietf.org/doc/html/rfc7644

!!! note "Experimental"
    NeoZen provides framework-neutral handlers: no framework adapter mounts them; route them in your app, as below. `neozen serve` mounts the Users and Groups endpoints on its own tables ([below](#in-neozen-serve)).

    Groups follow what Entra ID and Okta document, and haven't been tried with either yet: try your directory's on a test instance first.

## Quick Start

On NeoZen's SQL storage, `SCIMSubjectAdapter` (`neozen.storage.sqlalchemy.scim`) is the user adapter: SCIM users are subjects ([mapping](#in-neozen-serve)). If your console opens to another role than `admin`, pass it as `require_role`. If your application keeps a record of its own for each person, add it in the same transaction:

```python
from uuid import UUID

from neozen.core.scim import User
from neozen.storage.sqlalchemy.scim import SCIMSubjectAdapter


class PersonAdapter(SCIMSubjectAdapter):
    async def create(self, user: User) -> User:
        created = await super().create(user)
        session = self.subjects.session
        session.add(Person(id=UUID(created.id), email=created.user_name))
        return created
```

`SCIMGroupAdapter`, in the same module, is the group adapter: it keeps the groups of one directory, under the name you give it ([mapping](#groups)).

```python
from neozen.core.scim import SCIMGroupService
from neozen.storage.sqlalchemy.scim import SCIMGroupAdapter

# On the request's session: commit when the request succeeds, and roll back
# when it raises.
groups = SCIMGroupService(
    SCIMGroupAdapter(session, directory="entra"),
    base_url="https://api.example.com/scim/v2",
)
```

The name stays with the groups. It is the directory's, not its client's id: the client may be replaced, and two clients of one directory share its groups.

On other storage, write your own:

```python
from neozen.core.scim import SCIMUserService, SCIMGroupService
from neozen.web.scim import (
    UsersEndpoint,
    GroupsEndpoint,
    DiscoveryEndpoints,
)


# Implement adapters that bridge your User/Group models to SCIM
class MyUserAdapter:
    async def create(self, user): ...
    async def get(self, user_id): ...
    async def get_by_username(self, user_name): ...
    async def update(self, user_id, user): ...
    async def delete(self, user_id): ...
    async def list_all(self): ...


class MyGroupAdapter:
    # Without the members when the request excludes them: they may be many.
    async def get(self, group_id, *, members=True): ...
    async def list_all(self, *, members=True): ...

    # The attributes to change ({"display_name": ..., "external_id": ...}, or
    # some of them), and who to add and remove (a MembersPatch).
    async def patch(self, group_id, changes, members): ...

    async def create(self, group): ...
    async def get_by_display_name(self, display_name): ...
    async def update(self, group_id, group): ...
    async def delete(self, group_id): ...


# Wire it up
user_service = SCIMUserService(
    adapter=MyUserAdapter(),
    base_url="https://api.example.com/scim/v2",
)

users_endpoint = UsersEndpoint(user_service)
groups_endpoint = GroupsEndpoint(SCIMGroupService(adapter=MyGroupAdapter()))
discovery = DiscoveryEndpoints()

# Use in your framework's routes:
#   GET /Users -> users_endpoint.list(query_params)
#   GET /Users/{id} -> users_endpoint.get(id)
#   POST /Users -> users_endpoint.create(json_body), then a 201, with the
#     body's meta.location as its Location
#   PUT /Users/{id} -> users_endpoint.replace(id, json_body)
#   PATCH /Users/{id} -> users_endpoint.patch(id, json_body)
#   DELETE /Users/{id} -> users_endpoint.delete(id)
#   GET /Groups -> groups_endpoint.list(query_params)
#   GET /Groups/{id} -> groups_endpoint.get(id, query_params)
#   PATCH /Groups/{id} -> groups_endpoint.patch(id, json_body), then a 204
#   ... and the others, as for users
#   GET /ServiceProviderConfig -> discovery.service_provider_config_handler()
```

## Resources

NeoZen ships with the standard SCIM 2.0 User and Group schemas:

```python
from neozen.core.scim import User, Group, Email, Name, GroupMember

user = User(
    user_name="alice",
    display_name="Alice Smith",
    name=Name(given_name="Alice", family_name="Smith"),
    emails=[Email(value="alice@example.com", primary=True)],
    active=True,
)

group = Group(
    display_name="Engineers",
    members=[GroupMember(value="user_1", display="Alice", type="User")],
)
```

## Filtering

NeoZen includes a SCIM filter parser that supports:

| Operator | Meaning | Example |
|----------|---------|---------|
| `eq` | equals (case-insensitive for strings, but `id` and `externalId`) | `userName eq "alice"` |
| `ne` | not equals | `active ne false` |
| `co` | contains | `userName co "ali"` |
| `sw` | starts with | `userName sw "ali"` |
| `ew` | ends with | `userName ew "ice"` |
| `gt`, `ge`, `lt`, `le` | comparison | `count gt 5` |
| `pr` | present | `displayName pr` |
| `and`, `or`, `not` | logical | `active eq true and userName sw "a"` |

```python
result = await user_service.list_users(
    filter_expr='userName sw "alice" and active eq true',
    start_index=1,
    count=10,
)
```

## Discovery

The discovery endpoints expose:

- `/ServiceProviderConfig` -- features (filter, patch, sort, bulk, ...)
- `/ResourceTypes` -- User and Group resource type descriptors
- `/Schemas` -- attribute schemas for each resource type

```python
from neozen.web.scim import DiscoveryEndpoints, ServiceProviderConfig

config = ServiceProviderConfig(
    patch_supported=False,
    bulk_supported=False,
    filter_supported=True,
    change_password_supported=True,
)
discovery = DiscoveryEndpoints(service_provider_config=config)
```

## Errors

SCIM errors follow [RFC 7644 Section 3.12][scim-errors]:

[scim-errors]: https://datatracker.ietf.org/doc/html/rfc7644#section-3.12

```python
from neozen.core.scim import SCIMNotFoundError, SCIMUniquenessError

try:
    user = await users_endpoint.get("missing")
except SCIMNotFoundError as e:
    body = e.to_response()  # SCIM error JSON
    status = e.status  # 404
```

## Authentication

The endpoints don't check who calls them: your route does, before calling one. SCIM creates, replaces and deletes accounts, so only your identity provider's provisioning client may call it. Checking that the bearer token is active is not enough: so is any signed-in user's token, from any client.

Introspect the token, then pass the result to `may_provision`, with the client ids of the identity providers that provision accounts. It requires the token to be active, issued to one of them, and to carry the `scim` scope:

```python
from neozen.core.scim import may_provision

token = await token_service.introspect_access_token(bearer_token)
if not may_provision(token, client_ids={"okta-provisioning"}):
    return Response(status_code=403)
result = await users_endpoint.create(payload)
```

Register the provisioning client with the `scim` scope in its allowed scopes, and keep it off any client that users sign in to.

## PATCH

`patch` applies a PatchOp (RFC 7644 §3.5.2) and replaces the user with the result: `add`, `replace` and `remove`, on an attribute (`active`) or a sub-attribute (`name.givenName`), or `add` and `replace` without a path and an object as the value. This is how Entra ID and Okta deactivate a user. Entra ID's capitalized ops and string booleans (`"Replace"`, `"False"`) are accepted. The case of attribute names doesn't count. A path with a value filter (`emails[type eq "work"].value`) changes nothing; replace a multi-valued attribute whole instead.

On a group, only what the PATCH names changes. `members` are added and removed by id, whoever else another request adds or removes meanwhile:

| Operation | What it does |
|---|---|
| `add`, path `members` | adds those in the value |
| `remove`, path `members[value eq "…"]` (Okta, RFC 7644) | removes that one; several with `or` |
| `remove`, path `members`, with a value (Entra ID) | removes those in the value |
| `remove`, path `members`, without a value | removes everyone |
| `replace`, path `members` | makes those in the value the members |

Any other path on members answers 400. A PATCH of a group answers 204, without the members, as Entra ID asks and Okta accepts.

## In `neozen serve`

With client ids in `[oauth_server] scim_clients`, `neozen serve` mounts SCIM under `/scim/v2`: `/Users` and `/Groups` (list, filter, create, get, replace, patch, delete), `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`. Register the identity provider as a client that gets tokens for itself, with the `scim` scope:

```bash
neozen client create --name "Entra provisioning" --confidential \
  --grant-type client_credentials --scope scim
```

```toml
[oauth_server]
enabled = true
issuer = "https://auth.example.com"
scim_clients = ["<the client id it printed>"]
```

The identity provider then asks `/oauth/token` for a token (`grant_type=client_credentials`, `scope=scim`) and calls `https://auth.example.com/scim/v2` with it. A token from another client, or without the `scim` scope, gets a 401.

### Users

How SCIM users map to subjects:

- `id` is the subject's, a UUID.
- `userName` is the subject's email, the address it signs in with; it must be an email address. `emails` is that one address.
- `active` is the subject's `is_active`. A deactivated subject signs nobody in, by cookie or by token, and its sessions end, as they do when it is reactivated. Its OAuth tokens are refused while it is inactive, by a token service given `subject_status`, as `neozen serve`'s is.
- `DELETE` deactivates the subject: it stays, with its roles and history, and `GET` still finds it, inactive.
- A `password`, if the identity provider sends one (Okta can), replaces the subject's, and ends its sessions; it is never returned. The same password sent again changes nothing.
- A new `userName` isn't a verified address: the subject's `is_verified` becomes false.
- An account that administers the installation (`superuser`, `admin`, or a role granting `*:*`) can be deactivated, unless it is the last active superadmin. Its password, its email and its reactivation answer 403: whoever provisions could otherwise become an administrator, or bring one back. Change those in the console. A directory that syncs passwords gets that 403 for administrators at each sync.
- Names, `externalId` and phone numbers have no column in NeoZen's subjects, and aren't kept.

### Groups

A SCIM group is a NeoZen group that the directory keeps. `neozen serve` calls the directory `scim`, for all its `scim_clients`.

- `id` is the group's, a UUID, and `displayName` its name, of 128 characters at most. `displayName` and `externalId` are unique among the directory's groups: administrators may have a group of the same name. A PUT without an `externalId` leaves it; a PATCH removes it.
- `members` are users, by id. A group as a member, or an id that is no user, answers 400.
- The directory sees and changes its own groups only. The console shows them, with their keeper's name, and changes nothing of them.
- `DELETE` deletes the group. If the directory sends it again, it is another group, with another id.
- `excludedAttributes=members` is heeded on reads, as Entra ID sends it.
- Administrators give these groups roles in the console: global ones, or on resources outside organizations. Nobody is in charge of them but the directory. An application with access control of its own reads them as [principals](groups.md#principals).
