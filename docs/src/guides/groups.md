# Groups & Invitations

NeoZen provides a group management system distinct from RBAC roles:

- **Roles** grant permissions
- **Groups** organize subjects (departments, teams, projects)

A role the admin console assigns to a group is not checked by `has_permission` or the guards yet: assign roles to subjects.

For a team or a workspace that runs itself, with members, owners and roles that count, use [organizations](organizations.md).

## Groups

```python
from neozen.core.groups import GroupService, GroupRole
from neozen.storage.sqlalchemy.repositories import (
    GroupMembershipRepository,
    GroupRepository,
)

# On the request's session: commit when the request succeeds.
service = GroupService(
    group_repository=GroupRepository(session=session),
    membership_repository=GroupMembershipRepository(session=session),
)

# Create a group with the creator as owner
group = await service.create_group(
    name="engineering",
    description="Engineering team",
    owner_id="user_123",
)

# Add members
await service.add_member(
    group.id,
    "user_456",
    role=GroupRole.MEMBER,
    actor_id="user_123",  # must be admin/owner
)

# Change role (only owners can grant ownership)
await service.change_role(
    group.id,
    "user_456",
    GroupRole.ADMIN,
    actor_id="user_123",
)

# List members
members = await service.list_members(group.id)

# List a subject's groups
my_groups = await service.list_groups_for_subject("user_456")

# Remove (last owner cannot be removed)
await service.remove_member(group.id, "user_456", actor_id="user_123")
```

## Membership Roles

| Role | Capabilities |
|------|--------------|
| **owner** | Full control: manage members, change roles (including ownership), delete the group |
| **admin** | Manage members, change roles (except ownership) |
| **member** | Regular member, no management rights |

## Permission Rules

- Adding/removing members and changing roles requires admin or owner
- Only owners can grant or revoke ownership
- The last owner of a group cannot be removed
- Subjects can always remove themselves

## Groups Kept by a Directory

A group has a keeper. Administrators keep the groups above. A directory keeps those it sends over [SCIM](scim.md#groups), and an application keeps those it computes: everyone of one department, say.

Its keeper is named by `managed_by`, and no one else changes it: the other methods of `GroupService` and the console raise `ManagedGroupError`. Its members have no membership roles and it has no owner.

```python
group = await service.create_group("Sales", managed_by="rules")

# As often as the rules are computed.
change = await service.set_members(group.id, subject_ids, managed_by="rules")
change.came, change.left  # who joined, who left
```

`set_members` makes the list the group's, and returns the difference, so that the application can react, to a list that empties the group for instance. `change_members(group_id, add=..., remove=..., managed_by=...)` changes some of them, and leaves what another request does meanwhile. Names are unique per keeper.

Pass the group repository to `InvitationService(..., group_repository=...)` to refuse invitations to such a group as soon as they are made; `add_member` refuses them anyway.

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

The invitation system lets admins invite users via email with pre-assigned groups and roles:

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

# Create invitation
invitation, token = await service.create_invitation(
    email="newuser@example.com",
    invited_by="admin_1",
    group_ids=["grp_engineering"],
    role_names=["user"],
    message="Welcome to the team!",
)

# Send the email (use NotificationService or similar)
url = f"https://app.example.com/invite?token={token}"
# email_sender.send(...)

# Later: user clicks the link
details = await service.accept_invitation(token, accepted_by=new_user_id)
# details.email, details.group_ids, details.role_names
# Now apply the group memberships and role assignments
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
