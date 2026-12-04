# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.16.0] - 2026-12-04

Authorization says why it answers as it does, answers alike everywhere, and lists what it allows. One function, `decide`, answers for `has_permission`, for the guards of every framework and for list filters, and names the role or policy that settled it. Roles can include roles. The scopes of an API token can be permissions, within one project or organization.

**Upgrading**:

- Run `neozen db upgrade` (or your `env.py` with `run_neozen_migrations`). Both revisions only add columns. `0_16_role_includes` adds `roles.includes`, `roles.included` and `roles.own_permissions`; `0_16_bound_tokens` adds `api_tokens.scope_type`, `scope_id` and `resource_type`. A downgrade below the second stops while a bound token is in force, since without its columns such a token would reach everything its holder may: revoke those tokens first
- Policies combine without order: a DENY wins over any ALLOW, whatever the order of `add_policy`. A chain where an ALLOW stood before a DENY for the same request now refuses it
- `permissions_required`, on Flask, Litestar and Starlette, asks the policies given to the extension (`policies=`, none by default) as `has_permission` does. With a DENY policy there, the guards refuse what that policy denies, which they let in before
- `OwnerPolicy(allowed_actions=…)` takes permissions, matched with wildcards (`issue:*`); an action that isn't one (`edit`) raises `ValueError`. It compares the owner's id and the subject's as text, so an integer or UUID attribute matches the subject with that id
- A policy may be asked about a visitor who isn't signed in, as `ANONYMOUS`: type `evaluate`'s `subject_id` as `Principal` (`str | Anonymous`), and compare it with an id only when it is a `str`
- `missing_permission` (`neozen.web.auth.permissions`) requires `subject_id=`. A FastAPI dependency calls the backend's instead, which fills it in and asks the policies: `await get_backend(request).missing_permission(request.state.neozen_session, user, permissions)`
- Your own role or API token model keeps working: without the new columns, `includes=` and `bound=` raise `TypeError`. Add them to use either: `IncludingRoleModel` in `neozen.core.authz.services`, `BoundApiTokenModel` in `neozen.core.api_tokens`. A role repository of your own can take `lock_all()` (`LockingRoleRepository`), which makes changes to roles wait for one another; without it, two at once can each miss the other's until the next change

### Added

- `decide(held, policies, subject_id, permission, resource=None, context=None)`, the decision as a pure, sync function over `HeldRole` values, which an application whose roles live in its own tables can build. Given `token=` and the action's `scopes=`, it answers for an API token too. `AuthorizationService.decide` returns the `Decision`: `allowed`, `permission`, and the `reasons`, each naming a role with its scope and group, a policy, the default, or the token. `str(decision)` reads "repo:push allowed: role committer on project 42 through group packagers". `require_permission` raises `PermissionDenied` with it, as `decision`
- `ANONYMOUS`, for a visitor who isn't signed in: it holds no role. A policy may allow it
- `OwnerPolicy(owner_attribute="author_id")`, or `"assignee_id"`: one policy per attribute, and the reason names it
- Scopes from the resource: `AuthorizationService(scopes_of={Issue: lambda issue: [...]})` reads a resource's scopes from the row, so that `has_permission(subject, "issue:read", resource=issue)` counts a role on the issue's project or organization. A caller's `scopes=` still wins
- List filters: `permitted(held, policies, subject_id, permission, model, organization=…, resources={…})` in `neozen.storage.sqlalchemy` gives the `WHERE` clause of the rows a subject may reach, from the roles and policies the check reads. A policy with no SQL form makes it raise, unless the caller checks each row it shows (`checked_after=True`). `RoleService.held_roles` gives the roles it needs; `granting` and `in_scopes` sit beside `decide`
- `neozen.core.authz.testing`: `ungranted(permissions, roles)`, the permissions no role grants (a typo such as `project:raed`), and `disagreements(...)`, the rows on which a check and a list differ. `permissions_asked(app)` lists those in a Litestar application's guards
- Roles that include roles: `RoleService.create_role(..., includes=[...])` and `update_role(..., includes=...)`. A role holds what the roles it includes hold, transitively, and counts under their names for `roles_required` and Flask's `has_role`. A change to a role reaches those that include it. Cycles, unknown roles and `organization:owner` are refused. A role that another includes can't be deleted (`RoleIncluded`). `expand_roles` does the same for roles kept elsewhere. `neozen role create --include` and the console's role form take them
- API tokens as permissions: a scope shaped as a permission (`issue:write`, `project:*`) is one. On Litestar, `permissions_required(..., tokens=True)` lets a bearer token in when the holder holds each permission globally and one of the token's scopes grants it. `api_token_grant(request)` gives the handler the token's `TokenGrant`, for `AuthorizationService.decide(..., token=)` and `permitted(..., token=)`. `ApiTokenService.issue(..., bound=organization(org_id))`, or `bound=resource("project", project_id)`, binds a token to a place: the check counts the holder's global roles and those held there, and refuses an action elsewhere or in no place, `permissions_required` included. A route on a resource checks such a token in its handler

### Changed

- `HeldRole` moved to `neozen.core.authz.models`, and `neozen.core.authz` exports it; the old import still works

### Fixed

- On MariaDB, `0_15_removals` stopped halfway: it dropped the index on `groups.parent_id` while that column's foreign key still needed it. It drops the index on SQLite only, where the table is made again; elsewhere, dropping the column takes it along. A database left there carries on with `neozen db upgrade`. MariaDB isn't supported yet

## [0.15.0] - 2026-12-03

What 0.14 deprecated is removed: the owners and admins of groups, team scopes, nested groups, the groups of an invitation, and an organization's plan. This release also closes races between concurrent requests (see Security).

**Upgrading**:

- On 0.14, before upgrading: make each group that is a workspace an organization with `neozen group to-organization`, which 0.15 doesn't have. Convert roles in a team scope to organization or resource scopes with a migration you write, as only you know what their ids are
- Back up the database first. The upgrade is one-way: a downgrade past it is refused
- Run `neozen db upgrade` (or your `env.py` with `run_neozen_migrations`), then restart the application. `0_15_password_stamps` adds `sessions.password_stamp` and `password_reset_tokens.email`. `0_15_removals` drops `group_memberships.role`, `groups.parent_id`, `invitations.group_ids_json` and `organizations.plan`, and makes a group's name unique among the groups of one keeper, in an organization or in none (`uq_groups_name`, in place of `uq_groups_managed_by_name`; not on MariaDB, which has no index on expressions). On PostgreSQL, it rebuilds the `scopetype` type without `TEAM`, which locks `role_assignments` and `group_role_assignments` meanwhile, hence the restart
- It stops before changing anything while roles are in a team scope, assigned or offered by a pending invitation (it gives their count), or while groups share a name (it names them): convert or rename them, then run it again. On SQLite, where it makes `groups` again from 0.14's definition, it also halts if the table has columns that definition hasn't, or lacks some. On SQLite, the revisions before it are committed by then
- On standard error, it lists what someone may miss: owners and admins, who are plain members after it, with the ids of their groups; the groups pending invitations would have added to; nested groups; plans other than `free`. Give `group:manage` on a group to whoever should choose the members
- `neozen data restore` refuses a dump with roles in a team scope, invitations' included, with their count; of an older dump, it skips the columns that are gone
- Code that used what goes: see Removed. `PasswordResetService` and `AccountRecoveryService` require `api_tokens=` and `oauth_tokens=`, storage you wrote needs more methods, and `logout_other_sessions` takes the subject: see Changed

### Removed

- A group's owners and admins: `GroupRole`, `add_member(role=…)`, `change_role`, `get_member_role`, `create_group(owner_id=…)`, the `role` of `GroupMembership` and of the console's members (`get_group_members` gives the subjects, `add_group_member` takes no `role`), and the `update_obj` of `GroupMembershipRepository`. Someone in charge of a group has `group:manage` on it; without `authorization=`, `GroupService` lets only the application and those who leave change the members
- `actor_id=None` for the application, in `GroupService`: a `TypeError`, as in organizations. `actor_id=APPLICATION`
- `create_invitation(group_ids=…)`, `InvitationDetails.group_ids` and `InvitationService(group_repository=…)`: an organization's invitation
- The console's `create_group(parent_id=…)`
- `ScopeType.TEAM`, and `neozen role assign --scope-type team`: `ScopeType.ORGANIZATION`, or a resource with its type
- `Organization.plan` and the console's plan badges: plans belong to the application
- `neozen group to-organization`, and with it `neozen group`
- `neozen.core.deprecation`

### Security

These races between requests that run at the same moment affect every version up to 0.14.0:

- **Revoking all of a subject's OAuth tokens missed a refresh in flight.** Reuse detection, a replayed code, `end_oauth_tokens` (password reset, account recovery, deactivation, SCIM) and `OAuthClientService.revoke_grant` revoked or deleted the access tokens first, then the refresh tokens. A refresh committing meanwhile kept the tokens it made: on PostgreSQL an access and a refresh token, on SQLite an access token. Refresh tokens now go first, until a new look finds none live, then the access tokens.
- **The SQL rate-limit store lost count when a lock or a window ended.** Each request that had read the ended lock or window deleted the key, and with it the attempts the others had just counted: a burst of 30 TOTP guesses right after a lock got 20 or more checked, against a limit of 5. Some requests failed with `AttributeError`. The password lockout and the console's rate limiter did the same. A new window or an ended lock now forgets only what came before it (`RateLimitStore.forget(key, before)`). When a key was cleared meanwhile, the store returns no count. A request that writes its attempt after the window ended and was forgotten is refused: counted in the next window or not at all, it let one more through per request in flight at the window's end. To tell, the store keeps an ended lock for a while, records the end of a window as one, and leaves out the attempts made before it. The in-memory store wasn't concerned.
- **A sign-in that checked the old password outlasted a password reset or change.** It created a session after the change had revoked the others, and kept it. A session signed in through an adapter's `login_user` now keeps a digest of the password hash the sign-in checked (`sessions.password_stamp`, migration `0_15_password_stamps`), and ends once the subject's hash differs, as the console's sessions already did. `logout_other_sessions` lets the current session stand for the new password of the subject it is given, as the request stored it; called in another request, or not at all, the current session ends too. A first sign-in after a change of hasher settings stores the hash anew, which ends the subject's other sessions once. Sessions opened before the upgrade, and subjects without a `hashed_password`, aren't checked. `neozen.core.session` has `password_stamp`, `subject_stamp`, `stamp_holds` and `keep_session`; `SessionService.create_session` takes `password_stamp=`, which `stamp_session` changes.
- **The rehash at sign-in could write the old password back.** A password changed while a sign-in with the old one was being checked was overwritten with the old one, rehashed, on the first sign-in after a change of hasher settings. The password factor now writes over the hash it checked only (`swap`). If the password changed meanwhile, the sign-in fails; if another sign-in rehashed the same password, it stands.
- **Two superadmins deactivating each other on SQLite left none.** Both counted two before either wrote. `keep_a_superadmin` now begins the transaction first.
- **Concurrent requests got past the pending limits** of magic links, email codes, password resets and account recoveries: each counted before any had stored what it asked for. An account recovery's limit is also the number of guesses at the 6-digit code. A request now stores, then counts, and withdraws what it stored if over the limit, so requests at once count one another.
- **A link or code sent to an address the subject has changed since still worked**: a magic link, an email code or a reset link, while the old mailbox may be someone else's. They are refused. Reset links keep their address (`password_reset_tokens.email`, same migration); those sent before the upgrade have none, and aren't checked.

### Fixed

- Two failures reaching the lockout's limit together both locked and notified, and counted two locks, which doubled the length of the next one. One locks (`RateLimitStore.lock(key, until)`, which locks unless a lock is in force).
- On the SQL store, one failed password after a lock ended locked again: any failed sign-in deleted the ended locks, but not the attempts they had counted. The attempts an ended lock counted don't count any more, as in the in-memory store and the Litestar guide.
- Reactivating a subject in the console brings back none of the sessions or tokens, as over SCIM: a sign-in that checked the account before the deactivation could add a session after it.
- TOTP enrollment acted on the subject as the request had read it. A new enrollment after a confirmation left TOTP enabled with an unconfirmed secret; a confirmation after a disable left it enabled without a secret, which locked the account out of TOTP, and two confirmations with one code both succeeded. Each is refused now. A disable that read the subject before a confirmation leaves TOTP disabled, where it left it enabled without a secret; a sign-in that read it before a disable and a new enrollment can't spend a code's step again.
- `FileKeyManager` kept only the last retired key: a second rotation within `retention` dropped the one before, while ID tokens and JWT access tokens it signed still had to verify. Each retired key stays for `retention` after the rotation that retired it (`<path>.previous`, then `<path>.previous.<time>`), and a rotation deletes those older. Two processes rotating at once could lose the key the first made: rotations take turns, on a lock on `<path>.lock` (not on Windows). A process reading the keys during another's rotation finds them all. A rotation is told by the key file's inode as well as by the time, which a coarse clock can leave unchanged.
- A refresh token that doesn't rotate (a confidential client, with `rotate_refresh_tokens=False`) now stands for the last access token it gave. Each refresh revokes the one before: revoking the refresh token revoked only the access token it came with, leaving those of later refreshes (RFC 7009 §2.1). Of two refreshes with one such token at once, one gets `invalid_grant`, as does a refresh that a revocation of the token overtakes.
- A passkey's sign counter only goes up: of two sign-ins checked at once, the lower count could overwrite the higher, which weakens the detection of a cloned authenticator. Of two with one count, as a clone's would be, the second is refused; an authenticator that keeps no counter (always 0) still signs in.
- Revoking an API token in two requests at once revokes it, and writes it in the audit log, once.
- A reset link, a magic link or an email code that expires while being checked isn't spent.
- The console's group page offered every account to add, members included, and for a group of an organization, people the console then refused: it offers those not in the group yet and, for an organization's group, the organization's members.
- The discovery document listed the `address` and `phone` scopes, for which NeoZen's subjects have no claims. Hosts with `address` or `phone_number` on their subjects add them to `OIDCProviderMetadata(scopes_supported=...)`.
- A SCIM filter listed an object's fields again for each attribute of each resource: `GET /Users` with a filter over 1,000 users takes 2.3 ms, down from 6.0.

### Changed

- Protocols that an application's storage implements, for the fixes above: a repository's `ClaimingRepositoryProtocol` has `swap(obj, field, expected, value)`, which NeoZen's four backends implement (`expected=None` matches NULL; it counts the rows matched, so `expected == value` checks the field, and the row stays locked until the transaction ends). The TOTP factor's subject repository needs it, and so does the password factor's (`PasswordSubjectStorage`), which wrote over any hash without it. The WebAuthn credential repository and the TOTP factor's subject repository need `advance(obj, field, value)`, which the Peewee, Tortoise and plain SQL repositories now have too. `RateLimitStore` has `lock` and `forget`, and `increment` may return the key's lock. `EmailOTPCodeRepository` has `arm(code_id)`: a code is stored spent, and armed once the request is within the limit. The extensions' `SessionServiceProtocol` takes `password_stamp=` in `create_session` and has `stamp_session`. `PasswordResetTokenRepository.create` gets `email=`. `ApiTokenService` takes a `ClaimingRepositoryProtocol`.
- `logout_other_sessions` takes the signed-in subject, as the request that changed the password left it: `logout_other_sessions(request, subject)` on Litestar and Starlette, `logout_other_sessions(subject)` on Flask. The subject's id is compared with the session's as text: a UUID and its text are one subject. The current session takes the stamp of that subject's hash: read again, the hash could be one the request never saw, stored since by another (a stolen session's request would then stand for the new password), or not yet committed by this one.
- `password_stamp` moved from `neozen.admin.auth` to `neozen.core.session`; the old name still imports.
- `PasswordResetService` and `AccountRecoveryService` require `api_tokens=` and `oauth_tokens=`, `None` allowed: a host that issued tokens and left them out kept, after a reset or a recovery, a way in for the account's former holder, without any warning. Write `api_tokens=ApiTokenServiceFactory(session_factory, prefix=PREFIX)` if you issue API tokens, `oauth_tokens=OAuthTokenRevokerFactory(session_factory)` if you are an OAuth provider, and `None` for what you don't issue.

## [0.14.0] - 2026-11-30

### Added

- **Personal API tokens**, for a program that calls an API in a person's name: `ApiTokenService` in `neozen.core.api_tokens`, and `api_token_service(session)` on the SQL storage, in a new table, `api_tokens` (migration `0_14_api_tokens`). `issue(…, prefix=…)` returns the token and the secret, which is shown once: the host's prefix, which is required, then `generate_token`'s characters. Only the SHA-256 of the secret is stored, without a key, so tokens that an application hashed the same way move as they are, with or without a prefix. The caller chooses the expiry: `None` never expires. Scopes are names the application chooses, stored and returned (`token_scopes`). `validate` refuses unknown, revoked and expired tokens, and writes `last_used_at` once a minute at most. `list_tokens`, `revoke` and `revoke_all` list and end them. Issuing and revoking write to the audit log, through an `AuditRecorder` (`SQLAlchemyAuditRecorder`). `neozen db purge` deletes expired and revoked tokens.
- **API tokens on Litestar**: `NeoZenConfig(api_tokens=ApiTokenServiceFactory(session_factory, prefix=…))`, then `api_token_required(*scopes)` on a route, and `api_token_subject(request)` in it. Only that guard lets a token in: `login_required`, the role, permission and fresh-login guards, `get_current_user` and OAuth's consent ignore tokens, so a leaked token can't change an email or approve a client. A token without the route's scopes gets a 403, no valid token a 401, both with RFC 6750's `WWW-Authenticate` and never a redirect (`ApiTokenRefusedError`); a token in the query string gets a 400. A token for a subject the `subject_loader` doesn't load is refused. `api_token_required(sessions=True)` lets a signed-in session in too, without scopes, for an API that the application's pages call. A bearer with the tokens' prefix is a token; one without is a session, else a token, for tokens stored without a prefix. A prefix that is empty, or that begins the sessions' prefix or begins with it, stops the start.
- **Leaving ends a person's API tokens.** Deactivating them in the console, or over SCIM (an update to `active: false`, or a delete), revokes their tokens as it does their sessions, and reactivating them brings none back. A new password set over SCIM, or by the person, leaves them in place, since scripts use them. `end_api_tokens(session, subject_id)` does the same for a host that deactivates in code. `PasswordResetService` and `AccountRecoveryService` take `api_tokens=` (an `ApiTokenRevoker`, which `ApiTokenServiceFactory` is) and revoke the tokens with the sessions; a host that issues tokens should pass it, since whoever reset the password may have made one.
- **`neozen token issue`, `list` and `revoke`**: `issue --subject ID --name NAME --prefix PREFIX [--scope S]… [--expires-in DAYS]` prints the secret alone on standard output, once, and what it issued on standard error; without `--expires-in` the token never expires. `list [--subject ID] [--format json]` shows the tokens that still work, and `revoke ID` ends one. The audit rows name no actor: the command line acts for the application.
- **API tokens in the console**: Settings → API Tokens (`/settings/api-tokens`, replacing the "API Keys" page) lists every token that still works, with the holder, the scopes, when it expires (those that never do are flagged) and when it was last used. A person's page has an API Tokens tab. An admin revokes one, or all of a person's; the audit log names the admin. The console issues none: that would be acting as someone else. A plain admin can't revoke a superadmin's.
- **A guide to personal API tokens** (Guides → Personal API Tokens): issuing them, the routes that take them on Litestar and elsewhere, what ends them, and moving an application's tokens.

### Changed

- On Litestar, a bearer is read when the session cookie gives no session: a stale cookie hid a valid bearer. The cookie still wins when both are valid. `SessionServiceProtocol` has `token_prefix` (`DEFAULT_SESSION_TOKEN_PREFIX`), which `SessionServiceFactory` has too.
- **Roles given to a group count for its members**, while the group is active and the role in force, in the role's scope: in `has_permission` and `require_permission`, `roles_applying`, `scopes_granting` and `get_subject_roles`, hence in the framework decorators, Flask's `has_role`, and the console's sign-in. They had given no permission since 0.9.0, whatever the console showed. A role had through a group lets one take that role from someone, not give it, as one lasting until a date does (`roles_applying(lasting=True)` leaves both out). Only NeoZen's SQL storage finds them (`HeldRoleLookup`); another storage ignores them. A check is one query, the roles' columns included, where it was two. `neozen role show-subject` lists them, with the group.
- **A group can't have** `superuser`, `admin`, `organization:owner`, a role granting `*:*`, or the console's `require_role` (`GROUPS_CANT_HOLD`, `group_may_hold`). The console refuses them (`GroupRoleError`). They don't count when a group has one anyway: given earlier, a role that gained `*:*` since, or a `require_role` that changed. Pass yours with `RoleService(withheld_from_groups=…)`; `AdminService` takes `require_role`.
- The console's "add a role to a group" renews it when the group already has it, expired or not. It used to leave it as it was. It gives roles to the groups a directory keeps, which it refused, and "remove" takes the global role only.
- `OrganizationService.grant_to_group` and `revoke_from_group` give a group a role in an organization or on a resource, under the rules of `grant` and `revoke`. A role in an organization, or on a resource whose `within` names one, goes to that organization's groups only (`ForeignGroupError`), so that leaving the organization takes it; a resource outside organizations takes any group. `OrganizationService` takes `groups=`, as `organization_service` passes it. `RoleService.assign_role_to_group` and `revoke_role_from_group` write them, checking nothing else, as `assign_role` does; `RoleService` takes `group_role_repository=`. `revoke_in` takes groups' roles in the scope too.
- The console's access analyzer counts a group's roles as the checks do: global and in force, of active groups, and none a group can't have. It listed those of inactive groups, expired ones, those in an organization, and, among who has a permission, inactive people through their groups. A user's page lists the roles they have through groups. A group's page shows where each of the group's roles applies and until when, lists the expired ones, which "add" renews, and names the owners and admins who add members, since whoever they add gets the group's roles.
- The console locks a group while it checks who may add a member, and while it gives the group a role, so that the check sees a role given at the same moment (`GroupRepository.lock`, `AdminService.lock_group`).
- **Someone in charge of one group**: a role with `group:manage` (`MANAGE_GROUP`), given on the group (`group_scope(group.id)`). They add and remove the group's members with `GroupService`, which takes `authorization=` (or that of `organizations=`), beside the group's owners and admins until 0.15. Choosing the members gives them the group's roles: `OrganizationService.grant` and an invitation's grants refuse to put someone in charge of a group whose roles the giver lacks where the group has them, and of a group a directory keeps (`KeptGroupError`). The console names those in charge on the group's page.
- **Groups of an organization.** `GroupService.create_group(organization_id=…)` makes one, given `GroupService(organizations=…)`; the console's form offers the organizations. The group's members, the owner included, are members of the organization (`OrganizationService.require_member`, `NotAMemberError`), and leave its groups when they leave it (`OrganizationService(group_memberships=…)`, which `organization_service` passes). A group kept by a directory belongs to no organization. Group names are unique per organization and keeper, when created or renamed: two organizations can both have an "Engineering". The console checked no name.
- The `Group` protocol has `organization_id`; the `GroupRepository` protocol has `lock`, and `get_by_name` takes `organization_id`. `RoleAssignmentNotFound` takes `holder=`, to name a group.
- Roles of groups take a scope and an expiry, like a subject's, and a group has a role once in a scope: one migration, `0_14_group_roles`. Until now they gave no permission. So that no one gains a permission when they start to count, the migration expires those already there, for an administrator to renew, and keeps one of a role given twice. `neozen data restore` expires those of an older dump in the same way, and reports how many. The downgrade is refused while a group has a role in a scope.

### Deprecated

Each warns (`DeprecationWarning`) with what to write instead; 0.15 removes them.

- A group's owners and admins: `GroupRole`, `add_member(role=…)`, `change_role`, `get_member_role`, `create_group(owner_id=…)`. Put someone in charge of the group with `group:manage` on it, or make a workspace an organization: `neozen group to-organization GROUP --slug SLUG [--admins-as ROLE]` creates one with the group's members, the group's owners as owners and its admins with that role, and lists the group's roles and pending invitations to redo. The group stays as it was.
- `actor_id=None` for the application, in `GroupService`: `actor_id=APPLICATION`, as in organizations, where `None` is refused since 0.13.
- `create_invitation(group_ids=…)`: an organization's invitation.
- The console's `create_group(parent_id=…)`: no replacement, as a sync flattens groups.
- `ScopeType.TEAM`, given or checked: `ScopeType.ORGANIZATION`, or a resource with its type. A migration you write converts the assignments, as only you know what their ids are. `neozen role assign --scope-type team` warns too.
- `Organization.plan`: the application keeps plans. The console's organization forms no longer have it.

### Security

- **A reset, a recovery and a departure end OAuth tokens.** After an account recovery, an OAuth client's refresh token kept working for whoever had held the account. `PasswordResetService` and `AccountRecoveryService` take `oauth_tokens=` (an `OAuthTokenRevoker`; `OAuthTokenRevokerFactory(session_factory)` on the SQL storage) and revoke the subject's access and refresh tokens in every client, with the sessions. Deactivating a subject in the console or over SCIM revokes them too, so that reactivating it no longer brings a refresh token back. `end_oauth_tokens(session, subject_id)` does it in a host's code. A JWT access token lasts until it expires.

## [0.13.1] - 2026-11-26

### Security

- LDAP over `ldaps://`, or in clear with `allow_cleartext_bind`, didn't bind, from 0.10.0 to 0.13.0. `authenticate_user` and the repository's lookups always failed, so no one signed in, and `bind_async` (in `neozen.storage.ldap.connection`, not exported) connected for any password. StartTLS wasn't concerned. It binds again.
- LDAP follows no referral. ldap3 followed them to any host, and bound there with the service account's password, in clear or without checking the server's certificate, in every version. A search that the server meets with a referral raises `LDAPConnectionError`; references among the results are left out, as before.
- SCIM: deactivating someone (`active: false` or `DELETE`) or changing their password ends their sessions, as the console does, and reactivating them ends those left from an earlier deactivation. The same password sent again changes nothing. A new address isn't verified any more.

### Changed

- Flask: `login_required`, `fresh_login_required` and `is_authenticated()` read the user's `is_authenticated` instead of taking its absence for "signed out". A signed-in user of a class without one (no `UserMixin`) was turned away; it now raises `AttributeError`, and type checkers flag the loader that returns it.

### Fixed

- Flask, set up as the guides do, with `create_subject_loader`: `login_required` turned away whoever had signed in, in every published version, as NeoZen's `Subject` had no `is_authenticated`. It has one, always true.

The types changed for applications that check theirs:

- The signed-in user is anything with an `id`: `SubjectLike`, in `neozen.core.subject`, for the subject loaders, `get_current_user`, `login_user` and `AuthorizationEndpoint`. They wanted a `neozen.core.subject.Subject`, which the application's models and NeoZen's SQL `Subject` are not. In Flask, it also has `is_authenticated` (`FlaskSubject`, which `UserMixin` provides), so `current_user.is_authenticated` checks.
- `@login_required` and `@fresh_login_required`, with or without arguments, keep the view's type in Flask and Starlette; `@app.route` over them was refused.
- `RegistrationEndpoint` and `collect_allowed_origins` take the client service of any client model; `ListResponse` states which resources it holds. SCIM's `create` and `replace` take any body, which they validate.
- The extensions' `session_service` takes a `SessionServiceFactory`, as the guides pass it, and not only a `SessionService`: both are a `SessionServiceProtocol`, in `neozen.web.auth`.
- A `ResourcesIn` callback may name the parameters as it likes.
- `BulkImportResult.to_dict()` gives a `dict[str, Any]`, with readable values.
- Flask's `unauthorized_handler` takes a handler that returns what a view may, such as `(response, 401)`, and not only a `Response`.

## [0.13.0] - 2026-11-25

This release adds organizations, with members, owners, roles that apply in them, and invitations, and groups that a directory keeps over SCIM.

**Upgrading**:

- Run `neozen db upgrade` (or your `env.py` with `run_neozen_migrations`), then restart the application. It adds `managed_by` and `external_id` to `groups`, `resource_type` to `role_assignments`, an index that makes a role given once in a scope, the tables `organization_memberships` and `invitation_grants`, and three columns on `invitations`. Assignments stored twice are merged first, keeping the one that lasts longest
- On PostgreSQL, it rebuilds the `scopetype` type, which locks `role_assignments` meanwhile; connections opened before may fail once, hence the restart. It stops before changing anything if a view, a partial index, a check constraint or another column of yours uses the type: drop it first, and make it again after
- If your application has a table named `invitations` or `organization_memberships` in the same schema, rename it first: the migrations add their columns to the first, and take the second for NeoZen's
- A role assigned with a `scope_id` and no `scope_type`, by `assign_role(scope_id=...)` or `neozen role assign --scope-id`, applies everywhere (see Fixed). Look for them: `SELECT subject_id, role_id, scope_id FROM role_assignments WHERE scope_type = 'GLOBAL' AND scope_id IS NOT NULL`. `neozen role revoke --scope-id` takes one
- A dump from an older version that has an assignment twice isn't restored, not even in part: restore it with that version, then upgrade
- A model, a repository or a SCIM adapter you wrote, for groups or invitations, needs more, and so does code that stores `RoleAssignment` rows itself: see Changed

### Added

Organizations come with roles that apply in them:

- Organizations with members and owners: `OrganizationService` in `neozen.core.organizations`, and `organization_service(session, resources_in=...)` on the SQL storage. A membership records who belongs; roles, scoped to the organization, decide who may do what. It adds and removes members and owners, gives and takes roles in an organization or on a resource (`grant`, `revoke`), and deletes an organization. Only an owner gives more than they have there, or what they have until a date. It keeps a last active owner, and locks the organization so that two changes at once can't each miss the other
- The subject that asks for a change is named (`actor_id`) and checked: a subject, or `APPLICATION` for the application itself. `None`, the id of an anonymous user, raises `TypeError`
- Ending a membership takes the roles the member had in the organization and on the organization's resources, which the application names (`resources_in`, or `no_resources`), and the organization's pending invitations to their address. `revoke_in(scope)` takes every role given in a scope, for a resource that is deleted
- The built-in role `organization:owner`, which only `OrganizationService` gives and takes; the application adds permissions to it with `ensure_builtin_roles(owner_permissions=[...])`, which removes none
- Roles scoped to an organization, or to a resource with a type: `assign_role(..., scope=organization(id))`, `scope=resource("project", id)`, and the same on `revoke_role`. `ScopeType.ORGANIZATION`, `Scope`, `organization` and `resource` are in `neozen.core.authz`; their ids are text. A role on the project 42 is none on the document 42. `superuser`, `admin` and `user` are refused in an organization. An assignment model you wrote needs a `resource_type` column for roles on typed resources, and for those only
- `has_permission(..., scopes=[...])` and `require_permission`: global roles count, and those in any of the scopes, read in one query on the SQL storage. `scope_type` and `scope_id` keep working for one scope
- `RoleService.scopes_granting(subject_id, permission, resource_type=...)`: where a subject's roles grant a permission, to list what it may reach. `RoleService.roles_applying(subject_id, scopes)`

Invitations:

- Invitations to an organization: `InvitationService.create_invitation(..., organization_id=..., as_member=..., grants=[Grant("viewer", scope)])` invites a member, or a guest with a role on a resource, and `accept(token, subject_id=...)` adds the membership and the roles, unless the account is disabled. `invitation_service(session, config, key, organizations)` on the SQL storage
- The inviter, `invited_by`, must be allowed to give it all when they invite, and still when it is accepted; otherwise the invitation is revoked. It is `APPLICATION` for the application itself, and must be given. The subject's email must be the invitation's, and verified (`any_email=True` to accept another)
- Asked again for the same email, organization, membership and scopes, the pending invitation is renewed, unless it gives more than the inviter may. `withdraw_in(scope)` on `OrganizationService` takes what is pending in a scope off the invitations, as do `revoke_in` and the organization's deletion
- `InvitationService.revoke_invitation(actor_id=...)`: refused unless the actor may send the invitation. Without it, as before, no check is made; `None` raises `TypeError`. One that is renewed meanwhile is revoked as renewed, if the actor may send that one; `InvitationError` if it is renewed again and again
- `neozen.core.groups` exports `InvitationError` and its kinds

Groups and SCIM:

- Groups kept by a directory, or by a rule of the application's: `managed_by` names the keeper, which alone changes the group. `GroupService.create_group(managed_by=..., external_id=...)`; `set_members`, which returns who came and who left; `change_members`; `managed_by=` on `update_group`, `delete_group` and `get_group_by_name`; an empty `external_id` on `update_group` removes it. Everything else, the console included, raises `ManagedGroupError`. `InvitationService(group_repository=...)` refuses invitations to such a group. Their names are unique per keeper. They have plain members, no owner, and can't be given roles yet
- `GroupService.principals_of(subject_ids)`: the ids each subject acts as, the subject's and its active groups', for an application's access control lists. A disabled or unknown subject acts as no one
- SCIM groups on the SQL storage: `SCIMGroupAdapter(session, directory)` in `neozen.storage.sqlalchemy.scim`, which sees and changes one directory's groups
- `neozen serve` mounts SCIM `/Groups` next to `/Users`, for the directory `scim`; discovery lists them
- SCIM PATCH of groups: `SCIMGroupService.patch_group` and `GroupsEndpoint.patch`, with the two ways to remove a member, RFC 7644's path (`members[value eq "…"]`, Okta) and Entra ID's value. Members are added and removed one by one, so two requests at once don't undo each other. `excludedAttributes=members` is heeded on `/Groups`

The console, the command line and the documentation follow:

- The console's organization page lists members, owners and guests, adds members by their email and removes them, and makes and unmakes owners; the list shows the organizations without an active owner. An admin can't make owners, remove a member or delete an organization if that gives or takes a role they couldn't grant. `AdminConfig(resources_in=...)` tells the console which resources are an organization's
- The console names the keeper of a group
- `neozen role assign` and `revoke` take `--scope-type organization` and `--resource-type`; `show-subject` shows where each role applies
- Documentation: a guide to organizations
- Python 3.14 and 3.15 are declared as supported

### Changed

- A subject has one assignment of a role in a scope, expired or not (SQLite and PostgreSQL). `assign_role` renews an expired one; an application that stores `RoleAssignment` rows itself does the same, or gets an `IntegrityError`
- A role named `organization:owner` can't be created, and `ensure_builtin_roles` raises `SystemRoleError` if one of yours has the name: rename it first
- `neozen.core.groups`, groups: the `Group` protocol has `managed_by` and `external_id`, which `GroupService.create_group` always gives; `GroupRepository.get_by_name` takes `managed_by`; `GroupMembershipRepository` has `change_members`, `set_members` and `active_groups`. Models and repositories you wrote add them
- `neozen.core.groups`, invitations: the `Invitation` protocol has `organization_id`, `as_member` and `by_application`, and `InvitationRepository` has `list_pending_for_organization` and `list_pending_for_subject`; its `settle` refuses an invitation renewed since it was read, and its `get_by_id` reads the row again. An invitation that gives no membership and no grants is made as before, and needs none of them
- `neozen.core.scim.GroupAdapter`: `get` and `list_all` take `members=`; the adapter has `patch`. An adapter you wrote adds them
- New groups made by `GroupService` have UUIDs as ids, as the console's and SCIM's do; they were `grp_…`
- `GroupService.remove_member` and `change_role` raise `GroupNotFoundError` for an unknown group; they raised `NotAMemberError`
- `InvitationService.list_pending`, `list_pending_for_email` and `list_pending_for_organization` leave the expired ones out. They are marked so when their link is opened, as before; the repositories still list them
- The console's deletion of an organization ends the memberships and every role in it. It is refused while a member has roles on resources, unless the console was told which are the organization's
- The console: what a plain admin has until a date, they may take from others and no longer grant, as the console grants without an end
- The console no longer shows an organization as active or inactive, nor changes it. No code read the flag, so an inactive organization's members kept their access. `AdminService.update_organization` loses `is_active`. The column stays, for an application that reads it

### Fixed

- **Security**: `assign_role` with a `scope_id` and no `scope_type`, and `neozen role assign --scope-id` without `--scope-type`, gave the role everywhere. They are refused
- Upgrading a 0.9 database on SQLite, where the connection checks foreign keys (a host's, with `run_neozen_migrations`, or NeoZen's at startup on a database without a revision), lost the members of the groups and the roles given to groups, or stopped on `oauth_clients`: two migrations made a table again. They add their columns in place. `neozen db upgrade` wasn't concerned. A database already upgraded isn't repaired: compare its `group_memberships` and `group_role_assignments` with a backup
- `neozen serve` and the console wrote a session file for each request without a cookie, signed in or not, and removed them at startup only
- Two calls of `assign_role` at once, for the same role and scope, could store it twice: the second now renews the first (SQLite and PostgreSQL)
- On SQLite, an expiry given to `assign_role` in another time zone than UTC was stored as if it were UTC
- Console and `import_subjects`: on SQLite, the rows of an import were committed one by one, even in a transaction rolled back after
- SCIM: a malformed request gets a 400 where it got a 500: a PATCH with a body that isn't an object, `schemas` that isn't a list or a `path` that isn't a string; a string attribute (`externalId`, a member's `value`, `password`) that isn't one, or that no database stores; a multi-valued attribute that isn't a list; a filter through a string attribute, or on a number of thousands of digits; a body nested too deeply
- SCIM: in a PATCH, an attribute named in another case was ignored (RFC 7643 §2.1: case doesn't count); filters on `id` and `externalId` ignored the case, which counts; a null multi-valued attribute or `active` was refused where it means none. `neozen serve` sends a creation's `Location`, and `SCIMSubjectAdapter` gives `meta.created` and `meta.lastModified`, which were the time of the request
- Documentation: the authorization guide and reference built a `Role` from `Permission` objects, which fails when it is checked (a role's permissions are strings). The reference and the cheat sheet listed permissions other than those of the built-in role `user`. The groups guide called `remove_member` without `actor_id`

## [0.12.0] - 2026-11-24

**Upgrading**: run `neozen db upgrade` (or your `env.py` with `run_neozen_migrations`): it adds `auth_time` to `oauth_authorization_codes`. An authorization code model you wrote needs the column too.

### Added

- The authorization endpoint honors `prompt=login` and `max_age` (OIDC Core §3.1.2.1), which it refused: the user is sent to sign in again, and back with a mark signed over the request, so that a sign-in after it satisfies the request and only that one. The authorization code keeps when the user signed in; the ID token issued for it gives that time as `auth_time`. The adapters read the time from NeoZen's session; `handle_authorization_request` and `handle_consent` take it as `auth_time=`, and without it `prompt=login` and `max_age` are still refused (`login_required`)
- `OIDCProvider` in `neozen.core.oauth_client`: sign in through any OpenID Connect provider (Keycloak, Entra ID, Okta, ProConnect, `neozen serve`…). `await OIDCProvider.discover(issuer, client_id, client_secret, http_client=...)` reads the discovery document, refusing one that names another issuer. Each sign-in sends a nonce. The ID token's signature is verified against the provider's keys (fetched again once for an unknown key id, when the provider rotates them; RS256, ES256 and PS256 only), and so are its issuer, audience, `azp`, expiry and nonce. UserInfo, as JSON or a signed JWT, must name the same subject; its claims are added to the ID token's, and `OAuthUserInfo.raw_data` has them all. `email_verified` is taken from the claims, or from `trust_email=True` for a provider that verifies every email. The `oauth-client` extra now installs `pyjwt[crypto]`
- `neozen serve`: sign-out, on a page (`/signout`) and through RP-initiated logout (`/oauth/end_session`, listed in the discovery document as `end_session_endpoint`). A client's request with an `id_token_hint` issued to the signed-in user signs them out and redirects to the client's `post_logout_redirect_uri` (one of its redirect URIs), with its `state`; any other request asks the user first. Signing out ends the user's NeoZen session, so the cookie stops working even if copied
- `neozen serve`: back-channel logout. When a user signs out (on `/signout`, or from an app through RP-initiated logout), each client they granted access that registered a `backchannel_logout_uri` is sent a logout token, after the response; a delivery that fails is logged. The discovery document lists `backchannel_logout_supported`. A session revoked from the console, a password change or a deactivation send none yet
- `neozen client create --backchannel-logout-uri`: where the client receives logout tokens; `client show` prints it, `client list --format json` lists it
- `neozen serve`: SCIM users, for an identity provider (Entra ID, Okta…) that provisions accounts. With client ids in `[oauth_server] scim_clients`, it mounts `/scim/v2` (`/Users`, and the discovery endpoints); a call needs one of those clients' access tokens with the `scim` scope (`client_credentials`). `userName` is the subject's email, `active` its `is_active`, a `password` sent replaces the subject's; `DELETE` deactivates the subject. Groups aren't mounted. See "In `neozen serve`" in the SCIM guide
- SCIM PATCH (RFC 7644 §3.5.2): `SCIMUserService.patch_user` and `UsersEndpoint.patch`, with `add`, `replace` and `remove` on attributes and sub-attributes, as Entra ID and Okta send to deactivate a user. `neozen.core.scim.patch.apply_patch` works on any resource's JSON form
- `SCIMSubjectAdapter` in `neozen.storage.sqlalchemy.scim`: SCIM users on NeoZen's subjects, for an application that mounts the SCIM handlers itself. Their ids are UUIDs. An account that administers the installation (`superuser`, `admin`, or a role granting `*:*`) can be deactivated, unless it is the last superadmin, but its password, email and reactivation are refused (403)
- `OAuthProvider.user_info(tokens, state=...)`, which `OAuthClientService.handle_callback` calls: by default the UserInfo request it made before; a provider you wrote overrides it to check the tokens
- `neozen db purge [--older-than 7d]`, and `purge_expired(session, before)` in `neozen.storage.sqlalchemy.purge`: delete the sessions, OAuth codes and tokens, OAuth sign-in states, WebAuthn challenges, sign-in links, email codes, reset, verification and email change links that expired before then. No code deleted them, so these tables only grew
- Documentation: a FastAPI guide, on the Starlette adapter, and a migration guide from FastAPI Users

### Changed

- `EndSessionEndpoint` is generic over the client model, as the OAuth endpoints are: it type-checks with NeoZen's SQL client service
- The authorization endpoint refuses a `request` or `request_uri` parameter with `request_not_supported` or `request_uri_not_supported` (OIDC Core §6). It ignored them, so a client that put its `state` and `nonce` in a request object got neither back
- An adapter's default `login_redirect`, and `neozen serve`'s, build the `next` URL from the authorization request's parameters; they used the request's query string. A `login_redirect` you wrote is given the parameters to come back with, which may add `login_after` to the request's (`AuthorizationResponse.login_params`, `LoginNeeded.params`)
- `OAuthAuthorizationCodeModel` has `auth_time` (a `datetime`, or None)

### Fixed

- `neozen serve`: UserInfo answered `201 Created` instead of `200 OK`
- `OAuthClientService`: an account with two identities at one provider couldn't sign in with either, as `update_tokens` found both; it updates the one that signed in. `unlink_account` takes `provider_user_id` to choose, and raises `OAuthClientError` when it must and isn't given
- `IDTokenGenerator.generate` read a naive `auth_time`, as SQLite gives a stored time back, as local time: it is UTC
- The authorization endpoint accepts a POSTed authorization request, as OIDC Core §3.1.2.1 requires, on the three adapters and in `neozen serve`: a POST without a `consent_token` was taken for a consent form and refused (401). The consent form is still told apart by the token
- The client credentials grant asked without a `scope` got a 500 on SQL storage (it stored the missing scope as NULL); the token now has no scope, as RFC 6749 §3.3 allows

## [0.11.0] - 2026-11-20

**Upgrading**: run `neozen db upgrade` (or your `env.py` with `run_neozen_migrations`): it creates the `email_change_tokens` table, and indexes the OAuth access and refresh tokens by client and subject.

### Added

- `neozen serve` is an OpenID Connect provider when `neozen.toml` has `[oauth_server] enabled = true`: the OAuth endpoints under `/oauth`, discovery and JWKS under `/.well-known`, UserInfo, a sign-in page for end users (`/signin`, email and password) and a consent page. Experimental: no sign-out, second factor or SCIM routes; clients are registered with `neozen client create`. See "Sign apps in through NeoZen" in the self-hosted quickstart
- `create_admin_app(engine=...)`: an engine to share with the routes mounted beside the console
- `NeoZenFactory.create_discovery_metadata()` without a `base_url` describes a server reachable at the issuer
- `EmailChangeService` in `neozen.core.verification`: when a signed-in subject requests a new email, a single-use link goes to the new address. The email changes only when the link is followed. The old address is then told. The subject's other pending links stop working. An address another subject has gets the same response as a free one, and no link. These links are kept in a table, `email_change_tokens` (`EmailChangeTokenRepository`), so one can't pass for an email verification. `NotificationService` sends both emails (`email_change_url_template`), in English, with French strings in the built-in catalog. The admin console's email templates page shows them

### Changed

- `RoleService.create_role` refuses a name other than up to 64 letters, digits and `_ . : -` (starting with a letter or digit): the admin console puts role names in URLs and forms as they are, and one with `/`, `?` or `"` couldn't be removed. Admin console: the user export is a POST, since it writes an audit entry, which a link or a prefetch must not
- `login_user` on the three adapters revokes the session it replaces (the request's cookie, or its bearer token on Litestar), which stayed valid until it expired. Signing in again over a planted session ends it
- `SignInAttempt` folds the account to lowercase: on a case-insensitive lookup, each spelling of an email had a separate count
- The TOTP factor's `subject_repository` needs `advance(obj, field, value)`. It was optional, and without it two requests bringing one code at the same moment both passed, without a warning; NeoZen's `SubjectRepository` has it. `AdvancingRepositoryProtocol`, which detected it, is gone
- `neozen.toml`: an unknown section is an error, as an unknown key already was (`[oauthserver]` loaded as all defaults, and `config validate` found the file valid); a number, string or list setting given a value of another type is an error naming the setting
- `PasswordResetService`'s `subject_lookup` needs `get_by_id(subject_id)` besides `get_by_email`: completing a reset checks that the account is still active. A lookup you wrote adds the method
- `RoleService` is generic over the role and assignment models (`RoleService[Role, RoleAssignment]`), and `RoleModelProtocol` and `RoleAssignmentModelProtocol` are read-only: NeoZen's SQL repositories, and a host's, type-check against it without silencers. Its methods return the repository's model
- The OAuth model types in `neozen.core.oauth.models` are read-only protocols, as the token stores' became in 0.10: `OAuthGrantModel`, `OAuthAuthorizationCodeModel`, `OAuthAccessTokenModel` and `OAuthRefreshTokenModel` were base classes no model subclassed, so NeoZen's SQL models, and a host's, didn't type-check against the OAuth services. A model you wrote matches them by its attributes. `OAuthClientModel`'s methods (`is_scope_allowed` and the others) move to the `OAuthClientMethods` mixin, which NeoZen's `OAuthClient` uses; a client model you wrote inherits it, or defines them
- NeoZen's emails are translated: `NotificationService(locale="fr")` sends them in French, as do `MagicLinkConfig(locale="fr")` for the sign-in link and `EmailOTPConfig(locale="fr")` for email codes (now the `magic_link_email` template). Each template takes `locale` and `translator`. Their text comes from the built-in catalog, which no template read before, so every email was in English. Some English wording changed slightly; the HTML versions are plain paragraphs. The catalog's email keys changed (`email.greeting`, `email.link_expiry` and `email.ignore` are shared; `email.password_reset.greeting`, `.expiry`, `.ignore` and `email.otp.ignore` are gone)

### Removed

- The 20 `get_<model>_repository(session)` functions of `neozen.storage.sqlalchemy`: unused; build the repository, `SubjectRepository(session=session)`
- `ClientCredentials` and `OAuthErrorResponse` in `neozen.web.oauth`: unused, and `ClientCredentials.with_fallback` combined a Basic-auth id with a form secret, which RFC 6749 §2.3 forbids and `client_credentials()` refuses
- `RolePolicy`: listed before a DENY policy in a chain, a role's ALLOW won, against the rule that a DENY overrides any role; `has_permission` checks the roles itself, after the policies
- `neozen.toml`'s `password.hibp_threshold`, `webauthn.authenticator_attachment` and `webauthn.resident_key`: validated, applied nowhere
- Litestar's `login_required(scopes=)` and `LoginRequiredGuard(scopes=)`: the parameter had no effect. `roles_required` and `permissions_required` check what a subject may do

### Fixed

- CLI: `subject create` and `role create` printed "created successfully" before committing; a command given without a subcommand (`neozen db`) exits 2, not 0; `data dump` writes times with their zone (UTC), which SQLite had dropped
- `RoleServiceFactory.assign_role` takes `expires_at`, which it ignored
- `NeoZenFactory.create_engine()` and `SQLAlchemyProvider.from_config()` raised for an in-memory SQLite database: its pool takes no `pool_size`
- Sign-out deletes the session cookie with the attributes it was set with (`Secure`, `SameSite`, `HttpOnly`) on every adapter: a browser kept a `__Host-` or `SameSite=None` cookie
- Litestar's revocation endpoint answered `null` where the other adapters send an empty body
- A falsy subject from Starlette's or Litestar's `get_current_subject` (an anonymous user object) reached the authorization endpoint as a signed-in one
- Flask's sign-in redirects lost the app's mount point (`SCRIPT_NAME`) from `next`
- Revoking a subject's OAuth tokens for a client (a replayed code, a reused refresh token) and deleting a client scanned both token tables: they are indexed by client and subject now
- **Security**: a password reset link requested before an account was disabled still changed the password; it is now refused as an unknown link. Account recovery treated a disabled account as an active one and emailed it a code
- Admin console: granting a role to someone who had it on a team, or expired, saved no change, reported success, and wrote the grant in the audit log. Grants go through `RoleService.assign_role` now, which renews per scope; removing a role removes the global assignment the console shows
- Admin console: a plain admin could remove a role they couldn't grant, and join or leave a group, or delete an organization with roles they couldn't grant
- Admin console: the access analyzer and a user's Roles tab counted team-scoped and expired assignments, and inactive users, as roles in force
- Admin console: two superadmins removing each other at the same moment could leave none on PostgreSQL; the check now locks the role first
- Admin console: re-adding a group member with another role kept the old one
- Admin console: the access analyzer got a 500 on a malformed permission, and an organization's domain couldn't be cleared
- Admin console: the users on a role's page and on the sessions page linked to `subjects/<id>`, which no route serves
- Admin console: every audit entry's page failed with a 500. No audit page named the admin who acted
- Admin console: an audit entry for creating a user, role, group or organization names what was created; one for granting a role, toggling a permission, adding a member or importing users names the role, permission or member, or the count. They named none of it
- **Security**: `LDAPConfig` refuses an unencrypted connection (neither `ldaps://` nor StartTLS) unless `allow_cleartext_bind=True`, with or without a `bind_password`. With an anonymous search, every sign-in sent the user's password in clear
- Consent failed for every client that leaves `redirect_uri` out, as RFC 6749 allows with one registered URI: the consent page echoed the registered URI, while the consent token was signed over the request as sent
- A consent form that echoes an absent `nonce`, `state` or `scope` as an empty field was refused ("The consent form has expired or is invalid"): the consent token was signed with the field absent. Every empty field now counts as absent, as the PKCE fields already did
- The OAuth endpoints refuse a request that repeats a parameter (`invalid_request`, RFC 6749 §3.1 and §3.2), on every adapter: Flask kept the first value, Starlette and Litestar the last
- The Flask extension takes `cookie_path` and `cookie_domain` (`NEOZEN_COOKIE_PATH`, `NEOZEN_COOKIE_DOMAIN`), as the Starlette and Litestar adapters do, and clears the cookie on the same path and domain at sign-out. It had neither, so a Flask app couldn't share its sign-in across subdomains
- The discovery document no longer lists the `auth_time` claim, which no ID token included, nor the `offline_access` scope, which no code handles
- `SessionServiceFactory` and `session_service()` take `max_sessions_per_subject`, as the configuration reference described; `1` ends a subject's previous session when it signs in again. They ignored it, so the adapters' sessions had no limit
- `request_sessions` works in an application built before its event loop starts (at import time, as `neozen serve` builds its app): building the OAuth repositories on it raised `RuntimeError: no running event loop`

## [0.10.1] - 2026-11-19

### Added

- `run_neozen_migrations(connection)` in `neozen.storage.sqlalchemy.schema`, for an application with Alembic migrations of its own: called from the application's `env.py`, before its migrations, it lets `alembic upgrade head` migrate NeoZen's tables first, then the application's, on the database the application already knows, without a separate `neozen db upgrade` step. See "Bring Your Own Model"

### Fixed

- `neozen db upgrade` names the database it migrates, password hidden, and suggests how to pick another when it can't open it. Run from another directory, it used to fail with "unable to open database file" on the default `data/neozen.db`, without naming the file

## [0.10.0] - 2026-11-19

The OAuth 2.1 / OpenID Connect provider can now be embedded in a host application that keeps its users, sign-in and migrations: see "Embedding in a Host Application" in the OIDC guide. Also: the admin console can be mounted at any path and no longer loads anything from CDNs, groups, invitations and email OTP codes have SQL stores. A security review closed many gaps (see Fixed).

**Upgrading from 0.9.1**: run `neozen db upgrade`; `neozen serve` refuses to start on a database that hasn't run it. It moves NeoZen's revision from `alembic_version` to a `neozen_alembic_version` table. It adds two columns to `oauth_clients`, `totp_last_counter` to `subjects`, `used_at` to `oauth_authorization_codes` and `created_by` to `groups`, creates the `invitations` and `email_otp_codes` tables, and gives the OAuth tables' times a time zone on PostgreSQL. It lowercases subjects' emails and makes social accounts unique per provider identity and group memberships per member: if two emails differ only by case, or an account or membership is stored twice, it halts with a list. Fix those rows, then run it again. These are NeoZen's tables. Models you wrote that NeoZen uses (a user model, an authorization-code table) change in your migrations, run after NeoZen's: the columns they need are listed below. From 0.10.1, your Alembic `env.py` can run NeoZen's migrations itself (`run_neozen_migrations`).

Code that may need changing (details under Changed, Removed and Fixed):

- Constructors: `PasswordResetService` and `AccountRecoveryService` require `sessions=`; `OAuthTokenService` requires `subject_status`; the OAuth routers require `transaction`; OAuth signing needs `oauth_server.signing_key_file` or a `key_manager`; `OAuthClientService.handle_callback` requires `browser_state`; `DefaultHIBPChecker` requires `http_client`
- Durations are `timedelta`s: `SessionService(lifetime=, inactivity_timeout=)`, the adapters' `cookie_max_age`, and the others listed under Changed
- Repositories you wrote: `mark_used` returns whether it claimed the row, several need `claim`, `count_pending` counts expired tokens too, `EmailOTPCodeRepository.increment_attempts` counts in one statement, the group membership `get` is `get_membership`, the invitation `claim` is `settle`; custom models need `used_at` (authorization codes) and `totp_last_counter` (subjects)
- OAuth and OIDC: resource servers that introspect other clients' tokens go in `introspectors`; pass the signed-in subject to `EndSessionEndpoint` as `subject_id`; `RegistrationEndpoint` registers `authorization_code` and `refresh_token` clients only by default
- TOTP: the attempt limit now applies across requests (it locked no one out before). Each call to `authenticate` or `use_backup_code` counts. A form with one field for either kind of code, checked with `authenticate` and then `use_backup_code`, counts each bad code two times, so a few typos lock the user out of their backup codes too: call `verify(subject, code)`, which checks both as one attempt
- TOTP: `TOTPConfig.algorithm` is now used, so an application that set SHA256 or SHA512 must keep `SHA1` or have users enroll again
- `LDAPConfig` refuses a bind password over a connection neither `ldaps://` nor StartTLS
- Admin console: `cookie_secure` defaults to `True`; templates you wrote can't use inline scripts; mounted in Litestar, it needs `mount_path`
- Flask's `login_user` takes no `duration` or `fresh`
- CLI: `neozen subject create` has no `--password`; `neozen data populate` confirms first (`--yes`); `neozen serve` refuses yes/no settings it can't read

### Added

- The Flask adapter sends the blinker signals `user_logged_in` and `user_logged_out` from `login_user` and `logout_user`, in the request and after the session is created or revoked, with the user, IP address and user agent
- `FileKeyManager`: the OIDC signing key persisted as a 0600 PEM file, with a stable `kid` (RFC 7638 thumbprint) and a rotation that keeps the previous public key in the JWKS for a retention period. It refuses a key file readable by others, and one readable by its group unless `group_readable=True`
- The provider services work without session middleware: `AuthorizationEndpoint.handle_authorization_request` and `handle_consent` accept the subject id as a string (the host signs the user in). Litestar's `create_oauth_router` takes `login_redirect`, `id_token_generator` and `claims_provider`
- `OAuthTokenService(subject_status=...)`: a `SubjectStatusProtocol` (`async is_active(subject_id, *, client_id) -> bool`) consulted at each code exchange and refresh, so a disabled account, or one the host no longer lets into that client, gets `invalid_grant`
- `ClaimsProvider.get_claims` receives the `client_id` the claims are for, and returning `None` refuses the subject to that client at UserInfo
- `SubjectClaims.extra` for custom claims (`groups`, a role), and `SubjectClaims.for_scopes()`: the ID token and UserInfo include only the standard claims the scopes allow, plus the `extra` claims
- `PasswordFactor` refuses inactive subjects (`active_attribute`, `is_active` by default) with the same error and hashing work as a bad password
- `OAuthClientService.delete_client(client_id)` deletes a client with its grants, authorization codes and tokens
- A confidential client can be exempt from PKCE: `create_client(..., require_pkce=False)` or `update_client`. Public clients never are
- OIDC Back-Channel Logout: a client registers `backchannel_logout_uri`, and `LogoutTokenGenerator` signs the logout token naming the subject. Sending it is up to the host
- Admin console: the signed-in admin can change their password at `/account/password` (account menu > Change password), with the default password policy. A password change, from that page or elsewhere, ends the admin's other console sessions. The `neozen serve` bootstrap notice points to the page
- Bearer tokens in the Litestar adapter: when a request has no session cookie, the middleware takes the session token from `Authorization: Bearer <token>`. `login_user(request, None, subject)` returns a token without setting a cookie, for an API sign-in, and `logout_user` revokes the session whichever way its token came
- `logout_other_sessions` in the Litestar, Starlette and Flask adapters: after a password change, it revokes the signed-in user's other sessions and keeps the current one
- `SessionServiceFactory.revoke_all_sessions(subject_id, *, except_token_hash=None)`
- `session_service(session, secret_key, *, lifetime, inactivity_timeout)` in `neozen.storage.sqlalchemy`: a `SessionService` on the SQLAlchemy repository in a session the application already has (one per request), so sessions commit with the rest of the request's work, as `role_service(session)` does for roles. `SessionServiceFactory` uses it
- `FlaskSecurityHasher` in `neozen.core.crypto`: verifies password hashes taken over from Flask-Security-Too (argon2 or bcrypt, behind the `$fsx$` marker), and a successful sign-in rewrites them as Argon2id. See "Flask-Security hashes" in the Bring Your Own Model guide
- Flask role checks through NeoZen: with `NeoZen(app, role_service=RoleServiceFactory(...))`, `roles_required` and `permissions_required` check the signed-in subject's roles in NeoZen, loaded once per request, and `has_role` and `has_permission` give the same result in application code. `RoleServiceFactory.get_roles` returns a subject's roles with their permissions
- `run_sync` in `neozen.core.sync`, which imports nothing of Flask, for a host's synchronous code (a sync handler of any framework, a command, a job); `neozen.ext.flask` exports it too, for the host's views. A Flask guide section on threads and the event loop
- Migrations for a host application: `upgrade_schema(url)` in `neozen.storage.sqlalchemy.schema` and `neozen db upgrade` run NeoZen's migrations from the installed package, and `exclude_neozen_tables` is an Alembic `include_name` hook that keeps NeoZen's tables out of the host's autogenerate
- Bring Your Own Model guide: keeping your user table next to NeoZen's `subjects`
- Litestar guide: API clients, `__Host-` session cookies, running behind a reverse proxy, and login throttling and account lockout
- `SessionServiceFactory(lifetime=..., inactivity_timeout=...)`: the longest a session lasts after sign-in, and how long it may go unused. The factory used to fix them at 7 days and 1 hour
- `fresh_login_required` in the Litestar adapter, as in Flask's: a guard wanting a sign-in less than `max_age` old (15 minutes by default) for sensitive actions, sending an older session to sign in again
- `neozen.admin.bulk.import_subjects(service, rows)`, for moving an application's users to NeoZen: the CSV import's columns, plus `hashed_password` (kept as it is, for new subjects), `roles` (existing role names) and `key` (the application's id for the user). A row repeating an earlier email or key fails, existing subjects are skipped, and `BulkImportResult.subject_ids` maps the keys to subject ids, so it can run again. The admin console's CSV import takes the same columns
- A Status page in the docs: what is stable, experimental or a sketch
- `TOTPFactor.verify(subject, code)`: a TOTP code or a backup code, counted as one attempt. Checking the two in turn, with `authenticate` then `use_backup_code`, counts each bad code two times, so a few of them lock out the subject's backup codes too
- The admin console can be mounted at any path: under Starlette's `Mount`, behind a proxy's root path, or in Litestar with `AdminConfig.mount_path`. Its links, forms, assets and redirects follow the mount, it prepares its schema on the first request when the host doesn't forward startup events, and its session no longer replaces the host's. See "Admin Console in Your Application"
- SQL stores for groups, invitations and email OTP codes: `GroupRepository` and `GroupMembershipRepository` implement the core protocols, and `InvitationRepository` (an `invitations` table) and `SQLAlchemyEmailOTPCodeRepository` (an `email_otp_codes` table) are new; `groups` gains `created_by`. Run `neozen db upgrade`
- `OAuthClientService.revoke_grant(client_id, subject_id)` withdraws a user's consent to a client, with the codes and tokens it gave; the client's next request needs consent again
- `report_login` in the Flask and Litestar adapters: the login handler tells the sign-in rate limit how the attempt went
- `SignInAttempt` in `neozen.web.rate_limit`: the sign-in limit the three adapters and the admin console share, for a login handler limiting per account too. `check` counts the attempt against the account before the password is checked, `record` the outcome
- `fresh_login_required` in the Starlette adapter, as in Flask's and Litestar's
- `login_redirect` on the Flask and Starlette OAuth authorize handlers, as on Litestar's
- `redirect=False` on Litestar's `roles_required` and `permissions_required`, for an API: an anonymous client gets a 401
- `verify_hash(hasher, secret, hashed)` in `neozen.core.factors.password`: checks a hash off the event loop, an unreadable one counting as no match
- `DEFAULT_SESSION_LIFETIME` in `neozen.core.session.service`, the 7 days every session default uses
- `create_engine` exported from `neozen.storage.sqlalchemy`: an async engine with SQLite's foreign keys turned on
- `AdvancingRepositoryProtocol` in `neozen.core.repository`, implemented by `NeoZenRepository.advance`: moves a counter forward only if it is still lower, decided in the database
- `neozen.core.single_use.token_state`: whether a single-use token's record is used, expired or usable, shared by magic links and password reset
- `may_provision(token, client_ids=...)` in `neozen.core.scim`: whether an introspected access token may call the SCIM endpoints (active, issued to a provisioning client, with the `scim` scope). The SCIM guide checked only that the token was active

### Changed

- Durations in the public API are `timedelta`, no longer int seconds or hours, with the same defaults: `SessionService(session_lifetime_seconds, sliding_window_seconds)` → `lifetime`, `inactivity_timeout` (and the attributes); `EmailVerificationService(expiration_hours, cooldown_seconds)` → `expiration`, `cooldown`; `OAuthClientService.state_expiry_seconds` → `state_expiry`; `WebAuthnConfig.challenge_timeout_seconds` → `challenge_timeout`; `email_otp_email(lifetime_seconds)` and `NotificationService.send_otp_email(lifetime_seconds)` → `lifetime`; `NeoZenFactory.get_session_lifetime_seconds()` → `get_session_lifetime()`, `get_sliding_window_seconds()` → `get_session_inactivity_timeout()`. The TOML configuration keys are unchanged
- A remembered sign-in's cookie lasts as long as the session (its `lifetime`), on Starlette, Litestar and Flask. It used to last 7 days whatever the lifetime, so a longer session lost its cookie, and the user was signed out, after 7 days. `cookie_max_age` is now a `timedelta`, `None` by default for the session's lifetime; Flask's `NEOZEN_COOKIE_MAX_AGE` takes a `timedelta` or seconds. A session service you wrote and pass to an adapter needs a `lifetime` attribute
- `PasswordResetService` and `AccountRecoveryService` check the new password before spending the token or code, against the `password_validator` they take, the default `PasswordPolicy` without one; `complete_recovery` raises `PasswordPolicyViolation` for a refused password
- Exchanged authorization codes are kept and marked with a new `used_at` column, where they were deleted (run `neozen db upgrade`). Custom authorization-code models need `used_at`; the code repository passed to `OAuthTokenService` needs `claim`
- The admin console's settings and security policies pages are read-only: they show the configuration the console runs with (database, admin role, cookies, session lifetime, the password rules for admin password changes, the sign-in throttling)
- The admin console's settings subpages, mock-ups that accepted input and saved none of it, are read-only and show what is in force: the registered OAuth clients and the OAuth server settings, the social login providers, email settings and the built-in emails with sample values, the names users see (TOTP issuer, passkey and email sender names), the database's response time and schema revision. Those from `neozen.toml` are read from the file the console finds, never with a secret. The API keys and webhooks pages state that NeoZen has no such feature yet
- NeoZen's SQLAlchemy models live on a separate `MetaData`, not Advanced Alchemy's global `orm_registry`, so they never appear in a host's `create_all` or Alembic autogenerate. `neozen.storage.sqlalchemy` resolves its re-exports lazily: importing `oauth_models` registers only the five OAuth tables. Import `neozen.storage.sqlalchemy.schema` to get the whole schema in `Base.metadata`
- `PasswordResetService` and `AccountRecoveryService` take a required `sessions` argument (a `SessionService` or `SessionServiceFactory`) and revoke every session of the subject when its password is reset or recovered. Before, a session opened with the old password outlived the reset
- Subjects' emails are stored and looked up in lowercase, so signing in, password reset and the admin console find `Alice@example.com` as `alice@example.com`, and two subjects can no longer differ only by case. Existing emails are lowercased by the migration, or by `prepare_schema` on a database it stamps for the first time
- The migrations ship in the package (`neozen/storage/sqlalchemy/migrations/`), where they were at the repository root, and record NeoZen's revision in `neozen_alembic_version`, so a host's Alembic chain can share the database. The first upgrade adopts a 0.9 revision from `alembic_version`. The Docker image runs them with `neozen db upgrade` and no longer copies `alembic.ini`
- `asyncpg` and `ldap3` are no longer core dependencies: install the new `postgres` extra, or `ldap`. The `password` extra adds pwdlib's bcrypt support, to verify and rehash an existing bcrypt user base
- Flask adapter: `run_sync` runs every coroutine on one event loop per process, in a background thread; it used one loop per thread. An async engine with a connection pool now works from several threads (a threaded server, a job queue's workers), where connections used from another loop failed on PostgreSQL, and `run_sync` works inside a running loop. A coroutine no longer sees Flask's request context: an async subject loader that reads `flask.g` or uses Flask-SQLAlchemy's session must become a plain function
- Flask OAuth and OIDC endpoints are `def` views calling `run_sync`: as `async def` views, Flask ran each on a new event loop, which broke a pooled engine on PostgreSQL. Same URLs and responses
- Password, TOTP backup code and OAuth client secret hashing run in a worker thread, off the event loop, so a sign-in no longer blocks every other request of a Litestar or Starlette server, nor every thread sharing the Flask adapter's loop
- Session expiry: with `sliding_window_seconds` (an inactivity timeout) set, a new session first expires after the timeout, and each use extends it up to the lifetime. It used to start with the whole lifetime, so the window had no effect. Its default is now `None`, which keeps the behavior of an unconfigured session: it lasts the lifetime, 7 days
- The `postgres` extra installs psycopg: migrations run on a sync engine, and with only asyncpg, `neozen db upgrade` and `upgrade_schema` failed on PostgreSQL
- NeoZen needs Litestar 2.23 or later: the admin console names dependencies with `NamedDependency`, as Litestar 3 will require
- The admin console, `neozen serve` and `NeoZenFactory` refuse a secret key shorter than 32 characters, with the same message. `neozen serve` only warned; the console accepted any key. `ServeConfig.check_secret_key()` is removed
- `create_admin_app()` without a config reads `security.secret_key` and `database.url` from `neozen.toml` too, as `neozen serve` does
- Flask's `rate_limit` and Litestar's `RateLimitGuard` count failed sign-ins per client address and, on Flask, per account tried; a success doesn't count. The handler reports the outcome with `report_login`. Their default action is now `"login"`, and `RateLimitGuard` needs `NeoZenPlugin`, which records the outcome after the handler
- Starlette's `LoginRateLimitMiddleware` refuses `by_ip=False`: it limits per address only
- Litestar's role and permission guards send an anonymous visitor to sign in, as do Starlette's role and permission decorators given a `redirect_url`. They sent a 401
- Starlette and Litestar role and permission checks load the roles of the session's subject, where they used `user.id`. `AuthBackendBase.has_any_role` and `missing_permission` are replaced by `subject_roles(session)`
- Flask's `roles_required` and `permissions_required` without a role service call the user's `has_role()` method, as Starlette and Litestar do
- `has_permission` and the other authorization checks, `RoleService.assign_role` and `revoke_role` raise `ValueError` for a non-global `scope_type` without `scope_id`
- `RoleService.assign_role` of a role the subject already has in that scope renews the assignment (who granted it, when, its expiry), where it added another
- `RecoverySessionRepository` needs `claim(session_id, field, at)` and `count_started(subject_id, since)`, and the recovery session model `code_tried_at`. `RecoveryInitiation.verification_required` is removed
- The OAuth token, introspection and revocation handlers are built once, in `neozen.web.oauth.http` (`OAuthEndpoints`, `oauth_endpoints()`), for the three adapters; `in_transaction` takes a callable. Same URLs and responses
- `RolePolicy` keeps a subject's roles only during the check that sets them
- The admin console's security policies page shows the breach check, the password history and what sign-in attempts are counted per, from the configuration
- `AdminConfig.cookie_secure` defaults to `True`, as `neozen serve` and the adapters do. Set it to `False` only to serve the console over plain HTTP from a host other than `localhost`
- `RegistrationEndpoint` registers clients for `authorization_code` and `refresh_token` only, unless `allowed_grant_types` lists others: with `client_credentials`, whoever registers gets tokens for themselves. An empty `allowed_grant_types`, `default_grant_types` or `allowed_scopes` now allows none of them, where it meant the defaults
- `scim.User.active` is `None` when a request omits it; the service stores `True` for a new user and keeps the stored value on a replace
- `neozen subject create` no longer takes `--password`/`-p`, which put the password in the shell history and `ps`: it prompts for the password, or reads it from standard input with `--password-stdin`. The password must meet the default `PasswordPolicy`, as reset, recovery and the console's password change require
- `social_accounts` is unique per provider identity (`provider_id`, `provider_user_id`) and `group_memberships` per member (`group_id`, `subject_id`): run `neozen db upgrade`. It lists the duplicates and halts if there are any; remove the extra rows, then run it again
- The admin console's scripts and styles (Tailwind, htmx, Alpine.js, Chart.js, Pico) are bundled in the package and served from `/static`, no longer loaded from CDNs, and its `Content-Security-Policy` runs only those scripts. Templates you wrote (`templates_dir`) can't use inline scripts or `on…` attributes: use `data-confirm` on a form and `data-autosubmit` on a field, or a script under `/static`
- The group membership protocol's `get(group_id, subject_id)` is renamed `get_membership`: it clashed with the SQL repositories' `get(id)`. `Group`, `GroupMembership`, `Invitation` and `EmailOTPCode` are protocols with read-only attributes, and `GroupService` and `InvitationService` are generic over the store's models, so NeoZen's SQL models and an application's satisfy them
- The invitation repository protocol's `claim` is replaced by `settle(obj, status)`: a status set only while the invitation is pending, in one write
- `neozen data dump` writes every NeoZen table (dump version 2), and `data restore` adds the rows a database lacks, in every table. Version 1 dumps still restore
- `neozen data populate` confirms before adding the `password123` accounts; `--yes` skips the question
- `LDAPConfig` refuses a `bind_password` on a connection neither `ldaps://` nor StartTLS: the password crossed the network in clear by default. `allow_cleartext_bind=True` allows it, for a lab server
- `neozen.core.crypto.is_password_hash` and `neozen.core.factors.totp.is_usable_totp_secret` tell whether NeoZen can use a stored hash or TOTP secret
- `DefaultHIBPChecker` requires `http_client`: without one it passed every password, as if none had ever been breached
- Token introspection reports to a confidential client about the client's tokens only; another client's read as inactive (RFC 7662 §2.2). Resource servers that check any client's tokens are listed in `introspectors`, taken by `IntrospectionEndpoint`, `oauth_endpoints` and the three adapters' OAuth routers
- `EndSessionEndpoint` takes the signed-in subject as `subject_id`, and skips the logout confirmation only for an `id_token_hint` issued to that subject. Without it, every logout needs confirmation
- `LockoutManager.record_failed_attempt` is `count_attempt` then `lock_if_reached`, both public: an attempt can be counted before its outcome is known, and lock only once it failed
- `MagicLinkFactor` and `EmailOTPFactor.begin_authentication` give one response whether the email went, the subject is unknown or it requested too often: the `rate_limited` key is gone (the limit is logged)
- Flask's `login_user` no longer takes `duration` or `fresh`, which it ignored: a shorter session requested was silently a full one
- Flask's `roles_required` and `permissions_required` take `redirect=False`, as `login_required` does, to send an anonymous API call a 401

### Removed

- The `[security.rate_limit]` and `[security.lockout]` sections of `neozen.toml`, and `RateLimitConfig` and `LockoutConfig` in `neozen.config`: no code read them. The rate limiter and the lockout take `neozen.core.security`'s classes of the same names
- `neozen.core.events`, `neozen.core.hooks`, and in `neozen.core.audit` the `AuditLogger`, the audit stores and the event handler (`setup_audit_logging`), with `SQLAlchemyAuditLogStore`: no code emitted an event, ran a hook or wrote through them. The audit types (`AuditLogEntry`, `AuditActions`, `AuditOutcome`), which the admin console records with, stay
- `neozen.cli.database.DEFAULT_DB_PATH` and `neozen.serve.config.DEFAULT_DB_URL`: use `neozen.config.runtime.DEFAULT_DATABASE_URL`
- `RecoveryMethod.ADMIN_RESET`: account recovery never handled it, so a session started with it could never be verified
- `ConsentService`, `ConsentRepository` and `ConsentRecord`: the authorization endpoint never read their records, so revoking consent through them had no effect. Use `OAuthClientService.revoke_grant`
- `neozen.monitoring` (`HealthChecker`): unused. `neozen serve` serves `/healthz` and `/readyz`
- `FactorRegistry` and its errors from `neozen.core.factors`: no code called it. The built-in factors it was documented with didn't fit it
- `AuthenticatingFactorProtocol` and `EnrollableFactorProtocol`: no factor implemented them and no code called them. `ChallengingFactorProtocol` stays (magic links, email OTP)
- The admin console's "Impersonate" button: it changed only a banner, and wrote an audit entry as if the admin had acted as the user

### Fixed

- TOTP codes could be guessed without limit. `TOTPFactor` now locks a subject's TOTP and backup codes after repeated bad codes (`TOTPLockedError`), through a `LockoutManager` passed as `lockout`. The default counts in memory, within one process: pass a manager on a shared store with several workers
- Password reset and account recovery accepted new passwords that broke the password policy. A refused password still used up the reset link. The new password is now checked first; if refused, the link or recovery session can be used again
- A replayed authorization code was refused, but the tokens it had issued stayed valid. A replay now revokes the client's tokens for that subject (RFC 6749 §4.1.2)
- `PasswordFactor.authenticate` raised pwdlib's `UnknownHashError` (a server error) for a subject with a stored hash no configured hasher reads, such as one from a scheme the application dropped. It is now refused with `InvalidCredentialsError`, after the same hashing work as a bad password
- The SQL stores for password reset, magic link and email verification tokens now type-check as what `PasswordResetService`, `MagicLinkFactor` and `EmailVerificationService` take: the core token models are read-only protocols, which SQLAlchemy's `Mapped` columns match. Applications wiring them no longer need a cast.
- **The OAuth server works on PostgreSQL.** The OAuth tables stored times without a time zone, and asyncpg refused NeoZen's UTC times: creating a client, a grant or a token failed. The migration converts existing columns.
- Magic links, password reset tokens, backup codes and refresh-token rotation no longer use `UPDATE ... RETURNING`, which MariaDB and MySQL lack. MariaDB isn't a supported database yet: its `DATETIME` keeps whole seconds.
- Admin console: the login chart counts days in UTC, not in the PostgreSQL server's time zone.
- **OAuth routes persist their work.** `create_oauth_router`, `create_oauth_routes` and `create_oauth_blueprint` take a required `transaction`. Each request gets a session and transaction of its own, committed before the reply. Before, the routes shared one session and never committed, so concurrent requests failed and issued or revoked tokens were lost. `neozen.storage.sqlalchemy.request_sessions` and `request_transaction` provide this for SQLAlchemy; other backends pass `contextlib.nullcontext`.
- **Refresh-token reuse revocation persists after the refused request**, because an OAuth error now commits. Hosts calling `TokenEndpoint` directly must commit on `TokenError` too. Another client presenting a used token no longer triggers the revocation.
- Admin console: only live, global role grants open it; an expired or team-scoped `superuser` no longer does. A session that has ended reaches the login page instead of looping between `/login` and `/`. The last active superadmin can't be deactivated, deleted or demoted, by a form or a CSV import. A plain admin can't revoke a superadmin's session, or grant a user or group a role stronger than theirs.
- CSV import: a column the file doesn't have keeps that field as it is. Importing `email,username` used to reactivate deactivated accounts and unverify verified ones.
- **One-time things are used once.** Password reset and magic-link tokens, email OTP codes, recovery keys, backup codes, email verification tokens, invitations and refresh-token rotation are claimed in the database before anything happens, so two concurrent requests can't both succeed. `mark_used` now returns whether it claimed the row: a custom repository that still returns `None` refuses every link and code, so make it a conditional update returning a bool. Repositories for refresh tokens, email verification, backup codes and invitations must also implement `claim(obj, field, value)` (`ClaimingRepositoryProtocol`); other repositories need not.
- **A TOTP code is good once** (RFC 6238 §5.2), including the code that confirmed enrollment. Needs the new `subjects.totp_last_counter` column (`neozen db upgrade`); custom subject models need a `totp_last_counter` attribute.
- **WebAuthn:** `user_verification="required"` is enforced on the server, a challenge issued for a subject takes only that subject's passkey, and a failed attempt spends the challenge.
- `SQLRepository`: a `None` filter means `IS NULL`. It used to emit `= NULL`, which never matches, so `revoke_all_sessions` and token lookups found no rows on that backend.
- **A disabled account loses access.** `create_subject_loader` returns `None` for a deactivated subject, and `login_required` on Starlette and Litestar checks the subject as well as the session. `OAuthTokenService` and `NeoZenFactory.create_oauth_token_service` require `subject_status` (`neozen.storage.sqlalchemy.ActiveSubjects` for NeoZen's table, `None` to opt out); introspection reports a disabled subject's or client's tokens as inactive. Magic-link and email OTP factors refuse a subject for which `get_email` returns `None`.
- **Role and permission guards work on Starlette and Litestar.** Starlette's `roles_required` and `permissions_required` read an attribute that no code set, so they sent everyone a 401. Both adapters take `role_service=` on `NeoZenBackend` and `NeoZenConfig`, as Flask does, so roles in NeoZen's tables count.
- **`neozen serve` refuses to run without a real secret key.** The default was a published string. It also exits when a `NEOZEN_*_FILE` path can't be read, where it booted on the default database and key. `docker compose` and the Helm chart now require the key too. `NeoZenFactory` refuses a `security.secret_key` under 32 characters when building OAuth services, since an empty one made token hashes and consent tokens computable.
- **`neozen serve` and the CLI read `neozen.toml`** (`database.url`, `security.secret_key`, `session.cookie_secure`), below the environment. Serve, the CLI and migrations now share one way to find the database, so `NEOZEN_DATABASE_URL_FILE` works everywhere, and `neozen serve` creates the SQLite directory.
- `neozen config init` templates use `${NEOZEN_SECRET_KEY:}`, so `config validate` reports a missing key clearly and `--skip-secret` works on them.
- **LDAP verifies server certificates.** `ldaps://` accepted any certificate. `LDAPConfig` gains `start_tls` and `ca_certs_file`, and `get_one_by` raises when several entries match, where it signed in as the first.
- **SQLite enforces foreign keys** on NeoZen's engines (`neozen.storage.sqlalchemy.base.create_engine`), so deleting a subject removes its sessions and role assignments. Before, those rows were left behind.
- **`neozen data dump` keeps MFA.** It includes all that `restore` needs for a subject: `totp_secret`, `totp_enabled`, `totp_confirmed_at`, `totp_last_counter` and `password_changed_at`, so a restore no longer turns MFA off. The file is written with mode 0600.
- **Login limits count addresses and accounts separately.** `RateLimiter.make_keys`, `check_all` and `record_attempts`: one address spraying many emails, or many addresses on one account, now trip the limit. The admin console uses them on a store in the database, so the limit applies across workers. Starlette's `LoginRateLimitMiddleware` no longer treats any 2xx or 3xx as a successful login: call `report_login(request, success=...)` from the handler.
- Sliding sessions only ever extend. The first use replaced the 7-day expiry with the 1-hour window.
- A non-ASCII token is an invalid token, on sessions, verification and consent, where it caused a 500.
- Admin console: deleting a user no longer fails on a database that enforces foreign keys, which is every PostgreSQL. The audit entry named the deleted subject; its `details` keep the id now.
- **Social login state is bound to the browser.** `OAuthClientService.handle_callback` requires `browser_state`, the `state` of `begin_authorization` as kept in the session. Without it, an attacker could send a victim a callback URL for the attacker's provider account, and get the victim's provider identity on the attacker's account. The state is spent on first use. An empty provider user ID is refused, since it merged unrelated users.
- **OAuth signing keys are never silently in memory.** With several workers each had a key of its own, so tokens verified at random. `oauth_server.signing_key_file` (RS256) or `NeoZenFactory(config, key_manager=...)` is now required. `FileKeyManager` is safe across workers: first boot is atomic, and a rotation reaches the others.
- **The OAuth routes match across adapters.** `create_oauth_routes` and `create_oauth_blueprint` take `id_token_generator` and `claims_provider`, so OIDC clients on Starlette and Flask get an `id_token`. Flask's blueprint is exempt from `CSRFProtect`, which sent an HTML 400 to `POST /oauth/token`. The `starlette` extra installs `python-multipart`, which reading the forms needs.
- **Group roles are guarded.** `GroupService.change_role`, `add_member` and `remove_member` require `actor_id` (`None` for the application itself). A member can't promote themselves, only an owner touches ownership, and the last owner can't be demoted.
- **`AuthorizationService` respects scope and policies.** Without a scope only global roles count, so `admin` of one team isn't admin everywhere; with one, roles in that scope and global ones count. Policies run first, so a DENY overrides a role, and `default_deny=False` is honoured.
- **OAuth client policy is uniform.** Empty `allowed_scopes` or `allowed_grant_types` allow none, on every model; for scopes it used to allow all. A space-separated scope list is checked scope by scope. A client without the `refresh_token` grant gets and uses no refresh tokens. A disallowed grant gets `unauthorized_client`.
- **Revocation and introspection treat `token_type_hint` as a hint** (RFC 7009, RFC 7662), and revoking a refresh token revokes its access token.
- **Coming back after sign-in works the same everywhere.** `next` is a path, where it was an absolute URL built from the Host header, so it passes the new `neozen.web.auth.redirects.local_path` check that protects against open redirects. The OAuth routes redirect to `login_url` with a `next` back to the authorization request; on Flask and Starlette, an anonymous visitor's flow used to dead-end in an unread session key.
- **`prompt` isn't silently ignored.** `prompt=consent` shows the consent page even with a grant. `prompt=login` and `max_age` get `login_required` for a signed-in subject, since NeoZen can't tell when they signed in. `none` combined with another value is refused.
- `remember=False` sets a session cookie on Starlette and Litestar, as on Flask; it used to set a 7-day one. The consent page isn't cached or framed. Flask's `create_oauth_blueprint` returns the consent data as JSON when given no template, like the other adapters, and an anonymous `current_user` is treated as signed out. `rate_limit` on Flask supports `async def` views and non-`Response` returns. A runtime error in a Flask subject loader propagates instead of looking like "signed out".
- Bad input gets a client error instead of a 500: a multipart file as `client_id` or `client_secret`, and an `Origin` with an invalid port.
- **SCIM follows RFC 7644 more closely.** Comparing a date attribute works; an impossible comparison is a 400 where it was a 500. Filters reach only data attributes, never `password` or methods. `/ResourceTypes` and `/Schemas` return a `ListResponse`. PUT without `userName` or `displayName` is refused. A client-supplied `id` is dropped on create. A non-string `userName` gets a 400.
- **Config typos are errors.** An unknown key in a `neozen.toml` section, or a quoted boolean, used to be accepted silently.
- Admin console: confirmation dialogs for deleting and deactivating include their CSRF token. Sign-ins are audited, good and bad. The access analyzer uses the same permission matching as enforcement. The polled assignment count shows assignments, and the header search box searches users instead of a 404. Admin sign-in sessions default to `data/sessions`, and expired ones are purged at startup.
- `neozen serve --workers N` (or `NEOZEN_WORKERS`) starts: uvicorn refused several workers for an app object, so the command exited at once. The schema, built-in roles and first admin are set up once, before the workers start
- `neozen client` stores OAuth clients in NeoZen's database: `create`, `list`, `show`, `rotate-secret`, `activate` and `deactivate` used to print made-up values and save no data
- Admin console: deactivating a subject, from its page or by a CSV import, revokes its sessions; they stayed valid until they expired. Changing an admin's password revokes their sessions in the applications that sign in through NeoZen as well
- The token endpoint accepts a confidential client's secret as `client_secret` in the form (`client_secret_post`), which discovery advertised but the endpoint ignored
- PKCE: a non-ASCII code verifier fails verification instead of raising an encoding error
- SCIM filters are capped at 100 `and`/`or`/`not` operators: a long flat chain needs no parentheses but still ended in a `RecursionError`
- `OAuthGrant.granted_at` defaults to the time of each insert, not the time the module was imported, and a repeated consent updates it
- `LockoutManager`: when a lock ends, failures count from zero, where the SQLAlchemy store kept the old count and the next failure locked the account again. A failure during a lock no longer extends it or calls the notifier again. Progressive locks double at each lock since the last successful sign-in; they were capped at double the first
- The admin console's sign-in page had a "Forgot password?" link that went nowhere
- The admin console checked only adding a role to a group: a plain admin could remove a group's `superuser` role or delete the group that had it, and give a member any made-up membership role. Removing and deleting now need the power to grant the roles. A membership role is owner, admin or member
- The Peewee repository left a connection open in every worker thread it used; each operation now opens and closes one. An in-memory SQLite database, which got a different database per thread, is documented as unsupported
- LDAP: a search the server failed read as "no such user". `count` and an unbounded `get_many_by` stopped at 1000 entries without a warning. A `None` filter looked for the text "None". Failed or cut-off searches now raise `LDAPConnectionError`; `None` matches an absent attribute
- SCIM filters: `co`, `sw` and `ew` compared case-sensitively while `eq` didn't, and an attribute named like `nullable` or `trueValue` read as a literal. The parser's documentation no longer promises value paths (`emails[type eq "work"]`), which it refuses
- The plain-SQL repository's `create` returned its arguments, not the stored row, so the database's defaults were missing from it
- `get_many_by` with `limit` or `offset` gave pages in no particular order on every storage backend, so they could repeat or skip rows (on PostgreSQL, for instance). Pages now follow the primary key
- Two requests locking one rate-limit key at the same moment both inserted the SQL lock row. The second failed with an integrity error
- The factor protocols guide listed the password, TOTP and WebAuthn factors among those that implement them; only magic links and email OTP do
- The CLI's `subject` and `role` commands printed their errors on stdout, and `role assign` to an unknown subject printed "A foreign key is missing or invalid". Errors go to stderr, naming the subject
- `neozen data restore` stored a subject's password and TOTP secret as they came, a plaintext password or an unusable secret included; it now restores none of the file and lists them, as the CSV import does
- The admin console signed a user out of all their sessions on one click, without confirmation
- `neozen serve` read a misspelled yes/no setting as its default (`NEOZEN_BOOTSTRAP_ADMIN=flase` created the bootstrap admin), reported a port that isn't a number without naming the variable, and ignored `--port 0` and `--workers 0`. Such values are now refused with the variable's name
- The discovery document left `none` out of `token_endpoint_auth_methods_supported`, though public clients authenticate that way
- `TOTPConfig.algorithm` (`[totp] algorithm`) was never given to pyotp: codes and QR codes were SHA-1 whatever its value. It is now used; an unknown name is refused. An application that set SHA256 or SHA512 has enrolled its users with SHA-1: keep `SHA1`, or have them enroll again
- An invitation accepted while being revoked or declined could end both accepted and revoked: accepting claimed `accepted_at`, revoking and declining wrote `status`. Every change of status is now one conditional write. The one that comes second fails
- A password reset link went to the address as typed, not the account's: with a subject lookup folding case or Unicode, a look-alike address could receive it
- The admin console's change-password form checked the current password without a limit, so a stolen console session could guess it. It now counts with the sign-ins on that account
- Starlette's `LoginRateLimitMiddleware` didn't count a sign-in when the handler raised, so a request that made it fail was a free guess
- `logout_other_sessions()` with no one signed in failed with an `AttributeError`; its error now names the missing signed-in user
- Flask's `confirm_login` had no effect, so after the user gave their password again, `fresh_login_required` still sent them to sign in. It now replaces the session with a fresh one
- Magic links, email OTP and account recovery treated an unknown account differently from a real one (no `expires_at`, a `rate_limited` key only real accounts could get, `*****@***` for a masked address, no hint), so their responses told which accounts exist
- The attempt that reached the TOTP limit locked the account and sent the "account locked" email before its code was checked, so a right code on the last attempt signed in and still sent it. The lock now waits for a bad code
- The notification emails put their values into the HTML unescaped: the address in the lockout email, which can come from a forwarded header, could add markup or a link. Every value is now escaped, links included
- Any `id_token_hint` NeoZen had signed skipped the logout confirmation, whoever it was issued to: a site could log anyone out with a link that included a hint from the site's account
- A token, introspection or revocation request could authenticate the client in two ways at once, with HTTP Basic and a `client_secret` in the body. RFC 6749 §2.3 allows one method per request: such a request now gets `invalid_client`. The registered `token_endpoint_auth_method` is still not enforced: either way of sending the secret is accepted
- Any confidential client, an anonymously registered one included, could introspect any token and read its subject and scopes
- `neozen data dump` and `restore` kept 3 tables of 26 and dropped `created_at`, so a restored database lost passkeys, backup codes, social accounts, OAuth clients and groups; passkey-only users were locked out
- The admin console's role pages listed each role's permissions one character at a time
- `neozen serve` could keep the bootstrap admin's one-time password in the output buffer when output went to a pipe or a file (systemd, Hop3), so it never reached the logs
- A password reset or a magic link could be requested again each time the earlier ones expired, so a limit of 3 a day sent up to 72 reset emails a day, and 3 magic links an hour up to 12. The SQL stores now count unused tokens whether expired or not, and so should the `count_pending` of a store you wrote
- The security dashboard's sign-in chart read keys the service doesn't send, so the bars were always empty
- Two concurrent links of one social account, or two concurrent adds of one group member, could store a second row; every later lookup of it then failed
- The SQL rate limit store kept the attempts on an abandoned key for ever, so sprayed account names or rotating addresses filled `login_attempts`. Attempts older than a day are now deleted, with expired locks, and a lock stays in force once its attempts are gone
- The social login examples passed a provider to `register_provider`, which takes a configuration. The cheat sheet swapped the two repositories. They now use `register_provider_instance`, which keeps GitHub's primary-email lookup
- `delete` on NeoZen's SQLAlchemy repositories failed on MySQL, which has no `DELETE … RETURNING`, and on an object read in another session
- A plain admin could deactivate, delete, sign out or strip roles from a holder of a custom role granting `*:*`: the console protected only the role named `superuser`
- A refresh requesting fewer scopes gave a rotated refresh token with only those scopes, so the client lost the others for good. The new refresh token now keeps the grant's scope (RFC 6749 §6)
- A SCIM replace (PUT) without `active` reactivated a deprovisioned user
- The admin console's CSV import granted the roles in its `roles` column without checking that the admin may grant them: a plain admin could import a `superuser`. Imported roles now record who granted them
- The CSV import stored a `hashed_password` that wasn't a hash, plaintext included; it now refuses one that isn't an Argon2, bcrypt or Flask-Security hash
- A team-scoped permission check without a team id counted the subject's roles in every team
- Concurrent sign-ins on one account were all checked against the same count before any was recorded, so parallel guesses got past the limit. The account's count is now taken before the password is checked; a success still doesn't count against the address
- `neozen config show` printed the database URL's password, the SendGrid and Postmark API keys and the provider settings outside the known keys (an Apple `private_key`). It now masks every key ending in `secret`, `password`, `api_key` or `private_key`, every extra provider setting and URL passwords
- Email OTP codes could be guessed without limit: a code spent by bad guesses no longer counted against `max_pending_per_subject`, so each new code bought `max_attempts` more guesses. A spent code now stays pending until it expires. `EmailOTPCodeRepository.increment_attempts` must count in one statement
- Account recovery let anyone start any number of sessions on an account, each with a guess at the emailed code, and a backup code could be guessed without limit in one session. A subject may now start `max_requests` recoveries (5) per `rate_limit_window` (24 hours). A backup code, like an emailed one, gets one guess per session
- A role assigned two times couldn't be revoked: `revoke_role` failed on the two assignments, so the subject kept the role. It now removes every copy
- The CLI's commands created missing tables without stamping the database, so a later `neozen db upgrade` ran every migration on it, and on a database a version behind they failed on its missing columns. They now prepare it as `neozen serve` does: a new database is stamped, one behind is refused with "run `neozen db upgrade`"
- `prepare_schema` (the admin console, `neozen serve`) stamped a database made by NeoZen 0.9.0, which stamped none, as current without adding the columns added since; every query on subjects then failed. It now runs the migrations on it. A 0.9.0 stamp is also adopted without 0.9.1's `rate_limit_locks` table
- A group admin could remove an owner of the group
- `local_path` let a `next` with a tab or a newline through (`"/\t/evil.com"`), which browsers read as `//evil.com`: an open redirect after sign-in with Flask
- With an application's user table, Starlette and Litestar role and permission guards checked the roles of another id
- `[email.sendgrid]` and `[email.postmark]` were refused as unknown settings; configuration errors name sections as written in TOML (`[oauth_server]`, not `[oauthserver]`)
- Password reset and account recovery never recorded the new password, so the password history they enforce was always empty
- A password hash no hasher reads (an old scheme) gave a 500 when checking an OAuth client secret, a TOTP backup code, the password history or an admin console sign-in, and one such history row blocked every later password change of its subject
- An admin imported with a bcrypt hash couldn't sign in to the console, which verified Argon2 only. A Flask-Security (`$fsx$`) hash is refused like a bad password: the console has no setting for the salt
- Two requests sending one TOTP code at the same moment could both pass. With NeoZen's SQLAlchemy repository the accepted step is now recorded by a conditional update; an application's repository gets the same by implementing `advance` (`AdvancingRepositoryProtocol`)
- Two concurrent completions of one account recovery both changed the password, and concurrent guesses of the emailed code all got a try
- Concurrent bad TOTP codes could all be checked before any was counted against the attempt limit; an attempt is now counted before its code is checked
- An account recovery could be completed for a disabled subject. A password reset link was sent to one. `PasswordResetService` takes `active_attribute` (`is_active` by default, `None` to skip), as `PasswordFactor` does, and treats a disabled account as an unknown address
- Starlette's `LoginRateLimitMiddleware` with `by_ip=False` gave a 500 on every sign-in
- `prompt=login` or `max_age` from a visitor not signed in sent them to sign in only to refuse the request after
- With HIBP checking turned off, a password policy given a breach checker still called it
- `neozen client create` and `rotate-secret` printed the secret before storing it; a failed commit left the user with a secret that didn't work. A failed commit also leaked the CLI's database connection
- An LDAP search matching several entries was reported as a connection error
- The plain-SQL repository (`databases`) failed on PostgreSQL for `get_many_by(offset=...)` without a limit: it sent SQLite's `LIMIT -1`. The limit and offset are now bound parameters. Its tests run on PostgreSQL too
- Type checkers refused `SessionService` and `OAuthClientService` on NeoZen's SQLAlchemy repositories: the SQL `Session` and `OAuthClient` don't derive from `SessionModel` and `OAuthClientModel`. Those are now protocols, which the SQL models satisfy; a class deriving from them still works, but they no longer derive from `NeoZenModel`
- `TOTPFactor`'s default attempt limit counted per factor, and applications build one per request, so it never locked anyone out. The default count is now shared by the process
- A stored TOTP secret under 112 bits raised a bare `ValueError` at sign-in with pyotp 2.12, which refuses short secrets; one not in base32 did with any version. `TOTPFactor` now raises `UnusableTOTPSecretError`, an `InvalidTOTPCodeError`, whatever pyotp's version

## [0.9.1] - 2026-10-29

This maintenance release brings fixes, hardening, performance and cleanup. It also breaks a few behaviors, each for a security or correctness fix (see "Changed" and "Removed").

**Upgrading from 0.9.0**: run `alembic upgrade head` (in the container: `docker compose exec neozen alembic upgrade head`). It adds one table, and `neozen serve` refuses to start on a database that hasn't run it.

### Fixed

- **Security: account recovery by email accepted any code.** `verify_recovery` never checked the emailed code. The code is now derived from the recovery session with the secret key and checked; a bad one ends the session
- **Security: any admin console admin could make themselves superadmin**, by granting the `superuser` role or adding `*` to a role. Defining roles and permissions, granting or removing `superuser`, acting on a superadmin's account and CSV imports that update users are now superadmin only
- **Passkeys (WebAuthn) never worked**: registration and sign-in called a pydantic method on py_webauthn's dataclasses; a catch-all reported the error as "verification failed". Only the library's errors are caught now. A registration started again (a retry, a second tab) completes
- **The Docker image didn't build**: the license file was missing from the build stage. It now also ships the migrations, so `alembic upgrade head` runs in the container
- Admin console sign-in: the password check no longer blocks other requests, takes as long whether or not the email exists, and halts after five failures in 15 minutes
- `SessionService.revoke_all_sessions`, and email verification after a second token was sent, failed when several rows matched
- `RoleServiceFactory.has_role` and `get_subject_roles` counted expired and scoped role assignments
- The database health check always reported unhealthy
- CLI role commands committed what they had done before failing
- Flask's `fresh_login_required` didn't check freshness; it now wants a session started within `max_age` (15 minutes). Flask decorators work on `async def` views
- The Litestar rate-limit middleware didn't find a limiter set on `app.state` as documented, and let every request through; without a limiter it now fails
- `redirect_uri` was normalized before the exact comparison (`https://host` became `https://host/`), so some registered URIs never matched
- The Litestar and Starlette OAuth adapters didn't await an async `get_current_subject`, so a coroutine passed for a signed-in subject. Litestar's `/token`, `/introspect` and `/revoke` were refused by CSRF protection
- RP-initiated logout could be triggered from another site: it now needs confirmation unless the `id_token_hint` verifies, and refuses a `client_id` that isn't the hint's audience
- SCIM bodies of another shape returned 500 where a 400 was due; `"active": "false"` was read as true
- Dynamic registration accepted any `token_endpoint_auth_method` and `response_types`
- The admin audit log search only filtered the page shown, and the count ignored the search
- With several `neozen serve` workers, admin sign-ins were lost when a request reached another worker (sessions are now kept in `NEOZEN_SESSION_DIR`)
- `neozen serve` created tables without recording their Alembic revision, so a later `alembic upgrade head` clashed with them
- The admin dashboard showed the number of users as the number of role assignments
- On the SQL rate-limit store, a locked-out key was free again when its window ended, whatever the `lockout_duration`, and the store failed on SQLite. A new `rate_limit_locks` table (an additive Alembic revision) records the locks
- **An authorization code from `AuthorizationEndpoint` could never be redeemed**: the endpoint stores the code's HMAC, but the token service looked up the code itself. `AuthorizationEndpoint`'s `code_hash_key` must be the token service's `token_hash_key` (`NeoZenFactory` already uses one key for both)
- Magic links, password reset, account recovery, WebAuthn challenges, group invitations, social login state and `SessionService.list_sessions` failed with SQL storage on SQLite, which returns datetimes without a time zone
- SCIM filters on a multi-valued attribute (`emails.value ew "example.com"`, or `emails` alone) matched no resource; one matching value is now enough (RFC 7644 §3.4.2.2)
- An existing grant no longer skips consent when a client requests more scopes than the grant covers; consenting widens the grant
- An authorization request may omit `redirect_uri` only when the client has exactly one registered (RFC 6749 §3.1.2.3); the first of several was used before
- `code` and `state` are appended correctly to a redirect URI that already has a query string
- Introspection and revocation return 400 for `invalid_request`, and 401 with `WWW-Authenticate` only for `invalid_client`
- Without a consent template, the Starlette and Litestar adapters send `consent_required` with a 403 (it was a 200, and the Starlette one failed to serialize it)
- Client credentials in the `Authorization: Basic` header are form-decoded (RFC 6749 §2.3.1)
- Introspection returns `token_type: Bearer` for access tokens, and no `token_type` for refresh tokens
- Discovery advertises `plain` PKCE, which the server accepts
- SCIM: `count=0` returns no resources, only the total, and no page has more than the advertised `filter.maxResults` (200)
- SCIM `/ServiceProviderConfig` no longer claims `changePassword` support by default
- Dynamic client registration accepts only https redirect URIs (http on a loopback host), plus reverse-domain private-use schemes for native clients, and only the scopes in `allowed_scopes` (by default `openid profile email`); a client that requests none gets `allowed_scopes`, where it used to get every scope
- The rate limiter counts an attempt before deciding, so concurrent requests can't all pass on the same count
- `max_sessions_per_subject` is enforced: a new session past the limit revokes the subject's oldest one
- The `next=` parameter of the Starlette and Litestar login redirects is URL-encoded
- The Flask extension no longer turns a request refused by an earlier `before_request` hook (a CSRF check, for instance) into a 500
- Errors no longer pass silently: the HIBP check accepts the password only when the API is unreachable, and logs it; the admin console skips only missing rows; RP-initiated logout ignores only unknown clients and malformed ID tokens
- Admin console: logout is POST only, and `page` and `per_page` are validated (a bad value is a 400, `per_page` is at most 200)
- Updated dependencies with known vulnerabilities, among them `pyjwt`, `cryptography` and `starlette`
- A `[session]` table without `sliding_window` turned the sliding window off; it now keeps the one-hour default
- One failed row in a bulk import no longer makes the rows after it fail
- The raw SQL repository refuses column names that aren't fields of the model; they used to go straight into the query
- An admin console widget that polls after the session expired sends the browser to the login page; it used to show that page inside the widget
- The admin console and `neozen serve` close their database connections on shutdown

### Changed

- Every admin console change writes an audit entry naming the admin, the action and its target, and so does the CSV export, which is no longer cached and escapes values a spreadsheet would run as formulas
- `neozen serve` checks the database's Alembic revision at startup: a new database is created and stamped, an older one is refused until migrated
- With `prompt=none`, the authorization endpoint returns `login_required` or `consent_required` to the client, with no page; a malformed PKCE parameter is also sent back to the client
- 401 and 403 JSON bodies are the same in every adapter (`{"error": "unauthorized" | "forbidden", "detail": ...}`); Starlette sends a visitor who isn't signed in a 401 (it was 403)
- UserInfo meets a request without a token with a bare `Bearer` challenge (RFC 6750 §3.1); introspection responses are never cached
- Social login providers: a missing HTTP client is a `RuntimeError`, and only transport and response errors become `OAuthTokenError` or `OAuthUserInfoError`
- Configuration errors name the value they got. Settings typed as a set of choices are all checked
- The admin sessions page is paged
- The admin console's lists, counts and dashboards query the database a fixed number of times, whatever the number of rows: filtering, sorting and paging happen in SQL, and related rows come from joins. A permission check loads a subject's roles in two queries
- The Litestar plugin sends a visitor that `login_required()` refuses to the login page (it sent a 401 unless the app handled it); `redirect=False` still gives a 401, and a handler the app registers for `AuthenticationRequiredError` still wins
- `TOTPFactor` and `WebAuthnFactor` fail as soon as they are created if `pyotp` or `webauthn` is missing
- Result types are frozen dataclasses: `TokenPair`, `AccessTokenResult`, `TokenResponse`, `IntrospectionResponse`, `RateLimitResult`, `LockoutStatus`, `IDTokenClaims`, `AuthorizationResponse` and the other results NeoZen returns
- Every 429 response, from any adapter, has `Retry-After` and the `X-RateLimit-*` headers
- `id_generator` parameters default to a function returning a random hex ID (the default was `None`)
- `neozen serve` logs the configuration warnings (they were printed)

### Removed

- `OAuthClientService.cleanup_expired_states`, which deleted no rows and returned 0
- The admin console's unused `SUPPORT` and `AUDITOR` roles, `require_permission`, `require_admin` and `AdminUser`'s `can_*` properties and `has_permission`

### Added

- `registration_reply`, the HTTP answer to a dynamic registration request
- `role_service(session)`, a `RoleService` on the SQLAlchemy repositories
- Admin console responses forbid framing (`Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`) and send `X-Content-Type-Options` and `Referrer-Policy`
- Starting and ending an impersonation writes an audit entry with both the admin and the subject
- A CI check of the locked dependencies against known vulnerabilities (`pip-audit`)
- Demos: CSRF protection on every form; the `/api/test/*` endpoints that hand out sign-in links and codes exist only when `NEOZEN_DEMO_TEST_API=1`; the Flask demo follows only local `next=` paths
- Docs: HSTS and security headers, a recommended session limit, and the dynamic registration and CORS rules
- Benchmarks of the hot paths (`bench/run.py`) and a Performance page with baseline numbers
- The docs are built in CI, with `--strict`

## [0.9.0] - 2026-10-29

**First public release.** The bar for 0.9 is "clean": the docs, tests, packaging and reference deployment are all in good shape. 0.9 is not yet semver-stable, so the API may still change before 1.0.

### Added

- **OAuth server configuration**: `NeoZenFactory` builds the token service, authorization endpoint and key manager from `[oauth_server]`: lifetimes, refresh-token rotation, and an `issuer` shared by ID tokens, JWT access tokens and discovery
- **JWT access tokens** (RFC 9068), signed RS256 or ES256, behind the `jwt_access_tokens` switch. The key manager now supports EC keys
- **Optional PKCE for confidential clients** (`require_pkce = false`); public clients still need it
- **OIDC `nonce`**: the ID token returns the `nonce` sent with the authorization request
- **Discovery and JWKS routes** for each adapter: `create_oidc_router` (Litestar), `create_oidc_routes` (Starlette), `create_oidc_blueprint` (Flask)
- **dishka providers**: `SQLAlchemyProvider` (engine, per-request session, a repository for any model) and providers for the identifiers
- **CSRF protection** for the admin console and the OIDC consent form, which now includes a signed `consent_token` valid for ten minutes
- An Alembic revision that creates missing OAuth tables, adds the `nonce` column and makes the PKCE columns nullable
- `flask` and `starlette` extras for the framework adapters
- A CI check that installs the built wheel with no extra and runs the CLI
- Documentation site built with Zensical, with "NeoZen, in six slides" on the home page, and guides on protecting an app's forms against CSRF

### Changed

- Python requirement: 3.12.4+ (3.12.0–3.12.3 can't resolve PEP 695 type parameters in `typing.get_type_hints`, which the dependency-injection layer relies on)
- `pwdlib` and `dishka` are core dependencies
- `TokenEndpoint` takes the client service, and authenticates the client on every grant
- `oauth_server.issuer` and `jwt_access_tokens` replace `jwt_issuer`
- Custom authorization code models need a `nonce` attribute
- Public clients always rotate refresh tokens
- Token responses are sent with `Cache-Control: no-store`
- `neozen serve` sets the `Secure` cookie flag by default (`NEOZEN_COOKIE_SECURE`)
- The admin console shows a plain message when an action fails, and `/readyz` no longer returns database errors
- `phonenumbers` is imported only when a phone number is checked
- Build backend: `uv_build`
- Version: 0.1.0 → 0.9.0 across `pyproject.toml`, CLI `--version`, and `deploy/helm/Chart.yaml`

### Removed

- `AuthorizationCodeGrant`, an unvalidated second way of issuing authorization codes

### Fixed

- The admin console had no authentication and a hard-coded demo login. Every route except login and health checks now needs a superuser or admin
- The admin session ID is rotated at login. The admin is reloaded on each request, so a removed role takes effect at once
- The consent submission re-runs the checks of the original authorization request
- The token endpoint checks client secrets, and returns 401 for a bad client; public clients can't use the client credentials grant
- Revocation is limited to the caller's tokens, and public clients can't introspect tokens
- Authorization codes are single-use under concurrency, and a replayed refresh token revokes the client's tokens for that subject
- Rate limits are keyed on the peer address: clients could pick their bucket with `X-Forwarded-For`. Behind a proxy, set `FORWARDED_ALLOW_IPS`
- Security checks fail closed: a crashing pre-hook ends the operation, and factor enrollment errors propagate
- Litestar role and permission guards always returned 401; they now load the user, and deny with 403
- Flask runs async calls on one event loop per thread, and closes it when the thread ends
- The admin CSV export includes every subject, not the first 50
- Five admin pages failed to render
- The OAuth tables were missing from the Alembic baseline
- Repository deletes work whatever the model's primary key
- The wheel failed to import without the `phone` extra

## [0.8.0] - 2026-04-11

### Added

- **Reference deployment**: the `neozen.serve` package, with `ServeConfig` (environment variables, and a `_FILE` variant for mounted secrets), a first-run admin bootstrap with a grep-able credential banner, and `/healthz` and `/readyz` endpoints
- `neozen serve`, the production-mode CLI command
- Multi-stage `Dockerfile` (non-root user, healthcheck, OCI labels), `docker-compose.yml` with PostgreSQL 16, and a starter Helm chart
- Alembic migrations, with a 1.0 baseline and async-URL auto-translation
- **Account lockout email notification**, through `LockoutEmailNotifier`
- Admin console: bulk-operations UI, and live polling on the audit log, the security dashboard and the dashboard counters, via HTMX
- Demos: TOTP enrollment and 2FA login in the Litestar and Starlette demos, email OTP login in the Litestar demo
- Developer quickstart (5 minutes, embedded in your app) and self-hosted quickstart (10 minutes, `docker compose up`)

### Changed

- License: Apache 2.0, with the SPDX identifier and classifier in `pyproject.toml`

## [0.7.0] - 2026-04-10

### Added

- **SCIM 2.0 server**: User and Group resources, a recursive-descent filter parser (eq/ne/co/sw/ew/gt/ge/lt/le/pr, and/or/not), pagination and discovery endpoints
- **LDAP backend** (read-only) for OpenLDAP and Active Directory, through pure-Python `ldap3`, with bind-based password authentication
- **CSV bulk import and export** of subjects in the admin console, with a dry-run preview and per-row results
- End-to-end tests for the OIDC and SCIM flows
- Guides for OIDC, SCIM, LDAP, groups and email OTP

## [0.6.0] - 2026-04-10

### Added

- **OpenID Connect 1.0 provider**: signing keys, ID tokens, discovery, JWKS and UserInfo endpoints
- **OIDC extras**: consent management, RP-initiated logout, dynamic client registration (RFC 7591) and CORS helpers
- **Client credentials grant** for the OAuth server
- **Email templates** and `NotificationService`
- **Email OTP factor**: 6-digit codes by email, a 10-minute lifetime and constant-time verification
- **Groups**: membership with owner, admin and member roles, last-owner protection and cascade delete
- **Invitations** by email, with single-use tokens
- **i18n**: a framework-agnostic, catalog-based translator, with regional fallback (fr-CA → fr), `negotiate_locale` (RFC 4647) and `str.format` substitution, and built-in English and French catalogs
- `neozen data dump`, `restore` and `populate`, for JSON-based import and export and test data
- Cheat sheet

## [0.5.0] - 2026-04-09

### Added

- **Magic link factor**: passwordless email sign-in, with 15-minute tokens, rate limiting and protection against account enumeration
- Magic link sign-in in the demos
- **Bring your own model**: split `ReadableRepositoryProtocol` and `WritableRepositoryProtocol`, so consumers implement only what they need, and factory functions (`create_email_identifier`, `create_password_factor`) that need no `type: ignore`
- Documentation site with Material for MkDocs: architecture, factor protocols, storage abstraction, and guides for bringing your own model, Flask, Litestar, magic links, TOTP and RBAC

## [0.4.0] - 2026-03-24

### Added

- **Admin console**: sign-in, a dashboard, management of users, groups and organizations, permission tools (matrix, role builder, access analyzer), an audit log viewer, a security dashboard, and configuration pages
- **Audit logging**, with event types and persistence
- **Rate limiting**, per identifier and per IP, with middleware for Flask, Starlette and Litestar
- **Account lockout**
- **Password reset** and **account recovery** flows
- Health checks
- A GitHub Actions workflow, and Playwright browser tests

### Changed

- The shared authentication factories moved to `neozen.storage.sqlalchemy`

## [0.3.0] - 2026-03-22

### Added

- **TOTP factor** (RFC 6238), with QR code enrollment and optional backup codes
- **WebAuthn / passkey factor**, through the `webauthn` library
- **Social login** through `oauth_client`, with ready-made configurations for Google and GitHub, and OAuth routes in each adapter
- **Password policy**
- **Factor protocols** and a factor registry
- **Events and hooks**: an event bus and a hook manager
- **Configuration system**: `NeoZenConfig` from TOML and environment variables, validation, `NeoZenFactory`, and `neozen config`
- OAuth server: authorization, introspection (RFC 7662) and revocation (RFC 7009) endpoints, and a client service
- TOTP 2FA in the Flask demo, with backup codes

## [0.2.0] - 2026-03-19

### Added

- **RBAC** with roles, permissions and resource scopes, and role lifecycle events
- **Policy-based authorization** for rules RBAC can't express
- A first admin console: a Litestar app with Jinja2 templates and Tailwind
- Peewee, Tortoise and raw SQL storage backends
- `neozen role`

## [0.1.0] - 2026-01-16

### Added

- **Subjects**, with email, username and phone identifiers and auto-detection
- **Password factor**, Argon2id through `pwdlib`, with timing-safe comparison and rehash on login
- **Email verification**, with GitHub-style prefixed tokens
- **Sessions**: server-side, with HMAC-protected tokens, a sliding expiry window, per-subject limits and revocation, and secure cookie defaults (`Secure`, `HttpOnly`, `SameSite=Lax`)
- **OAuth 2.1 server**: token endpoint with the authorization code grant (PKCE) and refresh tokens
- **Storage**: SQLAlchemy 2.0 with Advanced Alchemy, behind repository protocols
- **Framework adapters**: a Flask extension in the shape of Flask-Login, a Litestar plugin with guards, and Starlette middleware and backend
- `neozen subject` and `neozen client`
- Demo apps for Flask, Litestar and Starlette, running on SQLite with no external services
- CI on builds.sr.ht
