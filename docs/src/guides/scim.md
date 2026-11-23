# SCIM 2.0

NeoZen implements [SCIM 2.0][scim] (System for Cross-domain Identity Management) for enterprise identity provisioning. This lets external identity providers (Okta, Azure AD, OneLogin, etc.) automatically create, update, and deprovision users in your application.

[scim]: https://datatracker.ietf.org/doc/html/rfc7644

!!! note "Experimental"
    NeoZen provides framework-neutral handlers: no framework adapter mounts them; route them in your app, as below. `neozen serve` mounts the Users endpoints on its own subjects ([below](#in-neozen-serve)).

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


# Wire it up
user_service = SCIMUserService(
    adapter=MyUserAdapter(),
    base_url="https://api.example.com/scim/v2",
)

users_endpoint = UsersEndpoint(user_service)
discovery = DiscoveryEndpoints()

# Use in your framework's routes:
#   GET /Users -> users_endpoint.list(query_params)
#   GET /Users/{id} -> users_endpoint.get(id)
#   POST /Users -> users_endpoint.create(json_body)
#   PUT /Users/{id} -> users_endpoint.replace(id, json_body)
#   PATCH /Users/{id} -> users_endpoint.patch(id, json_body)
#   DELETE /Users/{id} -> users_endpoint.delete(id)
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
| `eq` | equals (case-insensitive for strings) | `userName eq "alice"` |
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

`patch` applies a PatchOp (RFC 7644 §3.5.2) and replaces the user with the result: `add`, `replace` and `remove`, on an attribute (`active`) or a sub-attribute (`name.givenName`), or `add` and `replace` without a path and an object as the value. This is how Entra ID and Okta deactivate a user. Entra ID's capitalized ops and string booleans (`"Replace"`, `"False"`) are accepted. A path with a value filter (`emails[type eq "work"].value`) changes nothing; replace a multi-valued attribute whole instead.

## In `neozen serve`

With client ids in `[oauth_server] scim_clients`, `neozen serve` mounts SCIM users under `/scim/v2`: `/Users` (list, filter, create, get, replace, patch, delete), `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`. Register the identity provider as a client that gets tokens for itself, with the `scim` scope:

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

How SCIM users map to subjects:

- `id` is the subject's, a UUID.
- `userName` is the subject's email, the address it signs in with; it must be an email address. `emails` is that one address.
- `active` is the subject's `is_active`. A deactivated subject signs nobody in, by cookie or by token.
- `DELETE` deactivates the subject: it stays, with its roles and history, and `GET` still finds it, inactive.
- A `password`, if the identity provider sends one (Okta can), replaces the subject's; it is never returned.
- An account that administers the installation (`superuser`, `admin`, or a role granting `*:*`) can be deactivated, unless it is the last active superadmin. Its password, its email and its reactivation answer 403: whoever provisions could otherwise become an administrator, or bring one back. Change those in the console. A directory that syncs passwords gets that 403 for administrators at each sync.
- Names, `externalId` and phone numbers have no column in NeoZen's subjects, and aren't kept.

Groups aren't mounted: SCIM groups are plain member lists, NeoZen's have owners and roles.
