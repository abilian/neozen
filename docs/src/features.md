# Features

What each feature lacks, if anything, is on the [Status](status.md) page.

## Authentication

- **Passwords**: Argon2id hashing, a configurable password policy, and an optional check against Have I Been Pwned
- **Magic links**: one-time sign-in links sent by email ([guide](guides/magic-link.md))
- **TOTP**: authenticator apps, with backup codes ([guide](guides/totp.md))
- **Email OTP**: one-time codes sent by email ([guide](guides/email-otp.md))
- **WebAuthn / passkeys**: platform and roaming authenticators
- **Social login**: Google and GitHub, through the OAuth client ([reference](reference/oauth-client.md))
- **Sign-in through an OpenID Connect provider** (experimental): discovery, and ID tokens verified against the provider's keys ([reference](reference/oauth-client.md))
- **Identifiers**: email, username or phone number

## Sessions

- Token-based sessions, stored hashed, with a lifetime and an optional inactivity timeout ([reference](reference/sessions.md))
- Revocation of one session or of all of a user's sessions

## Authorization

- **Roles and permissions** (RBAC), with built-in roles and roles given to the first user: roles apply everywhere, in an organization or on one of your resources, and one call lists where someone has a permission ([guide](guides/authorization.md)). Roles the admin console assigns to a group are not checked yet
- **Policy-based checks** for rules that roles cannot express
- **Organizations**: members, owners, roles in an organization or on your resources, invitations to it, and one way for a membership to end ([guide](guides/organizations.md))
- **Groups and invitations**: groups kept by administrators, by a directory or by rules of your own, the ids a subject acts as for your access control lists, and invitations sent by email ([guide](guides/groups.md))

## Identity Provider

- **OAuth 2.1 server**: authorization code with PKCE, refresh token and client credentials grants; revocation and introspection; opaque or JWT access tokens
- **OpenID Connect 1.0 provider** (experimental): ID tokens, JWKS, UserInfo, discovery, consent, RP-initiated logout and dynamic client registration, `prompt=login` and `max_age` ([guide](guides/oidc.md))
- **SCIM 2.0 server** (experimental): User and Group resources, with filters, PATCH and discovery, as handlers your app mounts, and SQL adapters for both ([guide](guides/scim.md))
- **LDAP backend** (experimental): a read-only LDAP or Active Directory subject store, with bind authentication; no pooling or group lookups ([guide](guides/ldap.md))

## Administration

- **Admin console**: a Litestar app to manage subjects, roles, groups and sessions, with bulk import and export, and an audit log of the console's own actions. Its settings pages show the configuration in force, read-only: the console's own, the registered OAuth clients, and the applications' settings from `neozen.toml` (social login, OAuth server, email, the names users see)
- **`neozen serve`**: the console, the health checks and the database migrations in one self-hosted service ([quickstart](get-started/self-hosted.md)). With `[oauth_server]` enabled, it is an OpenID Connect provider too, and a SCIM server for users and groups with `scim_clients` (both experimental)

## Security

- Timing-safe comparisons for secrets and tokens
- Rate limiting, and account lockout your login handler calls ([configuration](reference/configuration.md)); TOTP and backup codes locked after repeated wrong ones ([TOTP](guides/totp.md#limiting-wrong-codes))
- An audit log of admin console actions; sign-ins and token grants are not recorded yet
- CSRF protection in the admin console and the OIDC consent form
- Refresh-token rotation, with replay detection; a replayed authorization code revokes the tokens the client holds for that subject
- Password reset and account recovery hold the new password to the password policy

## Integration

- **Frameworks**: adapters for [Flask](guides/flask.md) (with sign-in and sign-out signals), [Litestar](guides/litestar.md) and Starlette (which [FastAPI](guides/fastapi.md) apps use too)
- **Storage**: SQLAlchemy for everything; Peewee, Tortoise ORM and plain SQL for the generic repository only, not for sessions, OAuth, roles or the admin console ([architecture](developers/storage.md))
- **Your own model**: factory functions and protocols instead of base classes ([guide](guides/bring-your-own-model.md))
- **i18n**: catalog-based translations, with English and French built in
