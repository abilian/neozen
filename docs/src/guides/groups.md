# Groups & Invitations

A group is a set of people: a department, a team, a mailing list, a directory's group. What a group gives its members is the roles it holds.

For a team or a workspace that runs itself, with members, owners and its own roles, use [organizations](organizations.md). A group can belong to one.

## Groups

```python
from neozen.core.groups import GroupService
from neozen.core.organizations import APPLICATION
from neozen.storage.sqlalchemy import organization_service
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
)

# On the request's session: commit when the request succeeds.
organizations = organization_service(session, resources_in=projects_in)
service = GroupService(
    GroupRepository(session=session),
    GroupMembershipRepository(session=session),
    # For groups of an organization, and for who is in charge of a group.
    organizations=organizations,
)

group = await service.create_group("Engineering", description="Engineering team")

await service.add_member(group.id, "user_456", actor_id=APPLICATION)
members = await service.list_members(group.id)
my_groups = await service.list_groups_for_subject("user_456")
await service.remove_member(group.id, "user_456", actor_id=APPLICATION)
```

`actor_id` is who asks: a person, who must be [in charge of the group](#someone-in-charge-of-a-group), or `APPLICATION`, the application itself, which is refused nothing. Anyone may leave a group.

Names are unique per organization and keeper: two organizations can both have an "Engineering", and administrators can have one of their own.

## Roles of a Group

A role given to a group counts for each of its members, while the group is active and the role in force, in the scope it was given: `has_permission`, the framework decorators, `scopes_granting`, the admin console. Someone who leaves the group loses it at the next check.

The admin console gives groups global roles. The application gives them roles in an organization or on a resource, under the rules that give people roles there ([organizations](organizations.md#roles-on-resources-and-guests)):

```python
from neozen.core.authz import organization, resource

await organizations.grant_to_group(
    organization(agency.id), juniors.id, "viewer", actor_id=ann.id
)
await organizations.grant_to_group(
    resource("project", project.id),
    juniors.id,
    "editor",
    actor_id=ann.id,
    within=[organization(project.organization_id)],  # from the project's row
)
await organizations.revoke_from_group(
    organization(agency.id), juniors.id, "viewer", actor_id=ann.id
)
```

- **Giving a role to a group gives it to people to come.** Whoever gives it holds it where they give it, as for people, but for an owner of the organization.
- **A role in an organization, or on a resource that `within` places in one, goes to that organization's groups only** (`ForeignGroupError`): leaving the organization then takes it, as it takes a person's own roles. A resource outside every organization takes any group.
- **What a group can't hold**: `superuser`, `admin`, `organization:owner`, a role granting `*:*`, and the admin console's `require_role`. They are refused when given (`GroupRoleError`), and don't count if a group holds one anyway: a role can gain `*:*` after it was given. Whoever keeps a group, a directory say, would otherwise appoint administrators. Pass roles of your own to withhold with `RoleService(withheld_from_groups=...)`.
- **A role held through a group is for using, and for taking from others, not for giving on.** Given on, it would outlast its holder's membership, as a role held until a date would outlast its date.

`neozen role show-subject` lists the roles someone holds through groups, with the group.

### Upgrading from 0.13

Roles given to groups before 0.14 gave nothing. The upgrade expires them, so that nobody gains a permission by it, and the console lists them on the group's page as expired: add one again to renew it. A dump made by 0.13 is restored the same way.

## Groups of an Organization

```python
juniors = await service.create_group("Juniors", organization_id=agency.id)
```

Its members are members of the organization (`NotAMemberError` otherwise), and leave its groups when they leave it. The admin console's group form offers the organizations.

## Someone in Charge of a Group

Someone in charge of a group chooses its members. It is a role with `group:manage`, given on the group:

```python
from neozen.core.authz import MANAGE_GROUP, group_scope

await organizations.roles.create_role("group-keeper", [MANAGE_GROUP])
await organizations.grant(
    group_scope(juniors.id),
    bob.id,
    "group-keeper",
    actor_id=ann.id,
    within=[organization(agency.id)],
)
await service.add_member(juniors.id, carol.id, actor_id=bob.id)
```

They needn't hold the group's roles: choosing its members is what they were given. So whoever puts them in charge holds those roles, where the group holds them (an owner of that organization needn't). Nobody is in charge of a group a directory keeps (`KeptGroupError`). A group's page in the console names who is in charge of it, so that whoever gives it a role sees who will hand it out.

## Groups Kept by a Directory

A group has a keeper. Administrators keep the groups above. A directory keeps those it sends over [SCIM](scim.md#groups), and an application keeps those it computes: everyone of one department, say.

Its keeper is named by `managed_by`, and no one else changes its name or its members: the other methods of `GroupService` and the console raise `ManagedGroupError`. Administrators give it roles in the console: global ones, and roles on resources outside organizations, since it belongs to none.

```python
group = await service.create_group("Sales", managed_by="rules")

# As often as the rules are computed.
change = await service.set_members(group.id, subject_ids, managed_by="rules")
change.came, change.left  # who joined, who left
```

`set_members` makes the list the group's, and returns the difference, so that the application can react, to a list that empties the group for instance. `change_members(group_id, add=..., remove=..., managed_by=...)` changes some of them, and leaves what another request does meanwhile.

## Principals

An application that keeps access control lists of its own (a content repository, a forge) needs the ids a subject acts as: its own, and its groups'.

```python
principals = await service.principals_of([ann.id, bob.id])
principals[ann.id]  # frozenset of ids
```

- **Several at once**, in one query for up to 10,000. Checking a request takes one subject; showing who may open a document takes everyone concerned.
- **Every id asked for is a key.** A disabled subject, or an id that is no subject, has an empty set: it acts as nobody. Inactive groups don't count.
- **No roles.** These are the groups as sets of people, whoever keeps them.

The application checks its lists against those ids, and copies no memberships: someone who leaves a group in the directory loses what it opened at the next request. New groups have UUIDs as ids. If your entries refer to rows of your own, make one per group, with the group's id, when the group first receives a right. An entry for a deleted group matches nobody, as ids aren't reused.

## Invitations

An invitation to an organization brings its roles with it ([organizations](organizations.md)). `InvitationService` also keeps invitations of its own, which give global roles:

```python
from neozen.core.groups import InvitationConfig, InvitationService
from neozen.storage.sqlalchemy.repositories import InvitationRepository

service = InvitationService(
    config=InvitationConfig(
        accept_url_template="https://app.example.com/invite?token={token}",
    ),
    repository=InvitationRepository(session=session),
    token_hash_key="secret",
)

invitation, token = await service.create_invitation(
    email="newuser@example.com",
    invited_by=APPLICATION,
    role_names=["user"],
    message="Welcome to the team!",
)

# Send the email (use NotificationService or similar), then, when the user
# follows the link:
details = await service.accept_invitation(token, accepted_by=new_user_id)
# details.email, details.role_names: apply the role assignments
```

## Invitation Lifecycle

| Status | Description |
|--------|-------------|
| `pending` | Created, not yet acted upon |
| `accepted` | Successfully accepted |
| `declined` | Explicitly declined by recipient |
| `expired` | Token lifetime exceeded |
| `revoked` | Cancelled by an admin |

## Security

- Tokens use the standard NeoZen format with HMAC-SHA256 hashing
- Only the hash is stored in the database
- Single-use: accepting marks the invitation as `accepted`
- Default lifetime: 7 days
- Email addresses are lowercased for case-insensitive matching

## What Goes in 0.15

These warn (`DeprecationWarning`) in 0.14, saying what to write instead:

| Goes | Instead |
|---|---|
| A group's owners and admins: `GroupRole`, `add_member(role=...)`, `change_role`, `get_member_role`, `create_group(owner_id=...)` | Someone [in charge of the group](#someone-in-charge-of-a-group); an [organization](organizations.md) for a workspace |
| `actor_id=None` for the application | `actor_id=APPLICATION` |
| `create_invitation(group_ids=...)` | An organization's invitation |
| The console's `create_group(parent_id=...)` | Nothing: a sync flattens groups |

Until then, a group's owners and admins choose its members, as someone in charge does. A group that is a workspace becomes an organization, one at a time:

```console
$ neozen group to-organization grp_1234 --slug engineering --admins-as editor
```

It creates the organization with the group's members: its owners own it, its admins get `--admins-as`, and without that option, admins stop the command. The group stays as it was. Its roles and its pending invitations are listed, for you to redo where they should apply.
