# Configuration Reference

`neozen serve` reads `database`, `security.secret_key`, `session.cookie_secure` and `oauth_server` from `neozen.toml`, and `create_admin_app()` without a config reads `database.url` and `security.secret_key`; `NeoZenFactory` also reads `password`, `totp`, `webauthn`, `oauth.providers` and `oauth_server`. The other sections `neozen config init` writes (`email`, `authorization`, `admin`, `logging`, the rest of `session`) are read by nothing yet.

## Session Configuration

Passed to `SessionService` and `SessionServiceFactory`; durations are `timedelta`. See "Expiry" in the [sessions reference](sessions.md).

| Parameter | Default | Description |
|-----------|---------|-------------|
| `token_prefix` | `nz_session_` | Prefix for session tokens |
| `lifetime` | `timedelta(days=7)` | The longest a session lasts after sign-in |
| `inactivity_timeout` | None | Inactivity timeout: a session unused this long expires, each use extends it up to the lifetime. None for none |
| `max_sessions_per_subject` | None (unlimited) | Maximum concurrent sessions |

## Password Factor

`PasswordFactor` accepts a `PasswordHasherProtocol` implementation. The recommended hasher is `pwdlib.PasswordHash.recommended()` which uses Argon2id.

NeoZen provides `PasswordPolicy` for validation. Password reset and account recovery enforce it through the `password_validator` they take, the default policy below when given none; elsewhere, sign-up and password change, the application calls it:

| Setting | Default | Description |
|---------|---------|-------------|
| `min_length` | 8 | Minimum password length |
| `max_length` | 128 | Maximum password length |
| `require_uppercase` | true | Require uppercase letter |
| `require_lowercase` | true | Require lowercase letter |
| `require_digit` | true | Require digit |
| `require_special` | false | Require special character |

## Magic Link Configuration

`MagicLinkConfig` (frozen dataclass):

| Setting | Default | Description |
|---------|---------|-------------|
| `token_lifetime` | 15 minutes | Token validity period |
| `max_pending_per_subject` | 3 | Max pending tokens (rate limit) |
| `rate_limit_window` | 1 hour | Rate limit window |
| `token_prefix` | `nz_ml_` | Token prefix |
| `link_base_url` | `""` (required) | Base URL for verify endpoint |

## TOTP Configuration

`TOTPConfig` (frozen dataclass):

| Setting | Default | Description |
|---------|---------|-------------|
| `issuer` | (required) | App name in authenticator |
| `digits` | 6 | OTP code length |
| `interval` | 30 | Code rotation (seconds) |
| `backup_code_count` | 8 | Number of backup codes |
| `backup_code_length` | 8 | Backup code length |

## Password Reset Configuration

`PasswordResetConfig` (frozen dataclass):

| Setting | Default | Description |
|---------|---------|-------------|
| `token_lifetime` | 1 hour | Reset token validity |
| `max_pending_requests` | 3 | Max pending resets per subject |
| `rate_limit_window` | 24 hours | Rate limit window |
| `token_prefix` | `nz_pr_` | Token prefix |

`PasswordResetService` and `AccountRecoveryService` also take the session service as `sessions` (they revoke every session of the subject), the API and OAuth tokens to revoke with them as `api_tokens` and `oauth_tokens` (required, `None` where the host issues no such tokens: see [API tokens](../guides/api-tokens.md) and [OIDC](../guides/oidc.md)) and, optionally, a `password_validator`, such as `PasswordPolicyValidator(policy, hasher=..., history_repository=...)` for the app's own rules and a password history; without one they apply `PasswordPolicy()`. The new password is checked before the reset token is spent, so a refused password leaves the link usable.

## Rate Limiting

`RateLimitConfig` (`neozen.core.security`, frozen dataclass), passed to `RateLimiter`:

| Setting | Default | Description |
|---------|---------|-------------|
| `max_attempts` | 5 | Attempts allowed in the window |
| `window` | 15 minutes | Window in which attempts are counted |
| `lockout_duration` | 30 minutes | How long the key stays refused once over the limit |
| `by_ip` | true | Key by client address |
| `by_subject` | true | Key by subject, when one is known |

## Account Lockout

`LockoutConfig` (`neozen.core.security`, frozen dataclass), passed to `LockoutManager`:

| Setting | Default | Description |
|---------|---------|-------------|
| `max_failed_attempts` | 5 | Consecutive failures before the account locks |
| `lockout_duration` | 30 minutes | Length of the first lock |
| `progressive` | true | Lengthen the lock when the account locks again |
| `max_lockout_duration` | 24 hours | Longest lock, when progressive |
| `progression_multiplier` | 2.0 | Factor applied to each further lock |

Neither is read from `neozen.toml`: the application builds them. See [Login Throttling and Lockout](../guides/litestar.md#login-throttling-and-lockout).

## OAuth Server

The `[oauth_server]` section of `neozen.toml`. `NeoZenFactory` turns it into configured services: `create_oauth_token_service(...)`, `create_authorization_endpoint(...)`, `create_id_token_generator()` and `create_discovery_metadata(base_url)`. They raise `ConfigError` unless `enabled = true`. Token and code hashes are keyed with `security.secret_key`, which must be at least 32 characters (`neozen serve` and the admin console refuse a shorter one too).

| Setting | Default | Description |
|---------|---------|-------------|
| `enabled` | false | Allow the factory to build OAuth services |
| `issuer` | unset | The server's identifier: `iss` of ID tokens and JWT access tokens, and the discovery issuer |
| `access_token_lifetime` | `1h` | Access token validity |
| `refresh_token_lifetime` | `30d` | Refresh token validity |
| `authorization_code_lifetime` | `10m` | Authorization code validity |
| `require_pkce` | true | When false, confidential clients may skip PKCE. Public clients always need S256 |
| `allow_refresh_token_rotation` | true | Issue a new refresh token on each refresh and revoke the old one. Public clients always rotate |
| `scim_clients` | `[]` | Client ids whose tokens with the `scim` scope may provision users and groups; `neozen serve` mounts `/scim/v2` only when set ([SCIM](../guides/scim.md#in-neozen-serve)) |
| `signing_key_file` | unset | PEM file of the RS256 signing key, created with mode 0600 if missing |
| `jwt_access_tokens` | false | Issue RFC 9068 JWT access tokens (`typ: at+jwt`) instead of opaque ones; needs `issuer` and `jwt_audience` |
| `jwt_audience` | unset | `aud` claim of JWT access tokens |
| `jwt_algorithm` | `RS256` | Signing algorithm for ID tokens and JWT access tokens: `RS256` or `ES256` |

One key manager signs ID tokens and JWT access tokens and backs the JWKS: the factory's `key_manager`. Set `signing_key_file` (RS256), or pass a `KeyManager` signing with `jwt_algorithm` to `NeoZenFactory(config, key_manager=...)`. There is no in-memory default: each worker would sign with its own key. JWT access tokens are still stored hashed, so introspection and revocation work as for opaque tokens.

```toml
[oauth_server]
enabled = true
issuer = "https://auth.example.com"
access_token_lifetime = "15m"
jwt_access_tokens = true
jwt_audience = "https://api.example.com"
jwt_algorithm = "ES256"
```

```python
from neozen.ext.litestar.oauth import create_oauth_router, create_oidc_router
from neozen.storage.sqlalchemy import (
    ActiveSubjects,
    request_sessions,
    request_transaction,
)
from neozen.storage.sqlalchemy.oauth_repositories import (
    OAuthAccessTokenRepository,
    OAuthAuthorizationCodeRepository,
    OAuthClientRepository,
    OAuthGrantRepository,
    OAuthRefreshTokenRepository,
)
from neozen.web.oidc import DiscoveryEndpoint, JWKSEndpoint

factory = NeoZenFactory(load_config(), key_manager=my_persistent_key_manager)
# Built once, at startup; each request gets its own session behind `sessions`.
sessions = request_sessions(factory.create_session_factory())
client_repo = OAuthClientRepository(session=sessions)
code_repo = OAuthAuthorizationCodeRepository(session=sessions)
client_service = OAuthClientService(client_repo, PasswordHash.recommended())
token_service = factory.create_oauth_token_service(
    client_repo,
    code_repo,
    OAuthAccessTokenRepository(session=sessions),
    OAuthRefreshTokenRepository(session=sessions),
    subject_status=ActiveSubjects(factory.create_session_factory()),
)
authorization_endpoint = factory.create_authorization_endpoint(
    client_service, OAuthGrantRepository(session=sessions), code_repo
)
oauth_router = create_oauth_router(
    client_service,
    token_service,
    authorization_endpoint,
    transaction=request_transaction(sessions),
)
# Discovery and JWKS under /.well-known, so resource servers can verify tokens
oidc_router = create_oidc_router(
    DiscoveryEndpoint(factory.create_discovery_metadata("https://auth.example.com")),
    JWKSEndpoint(factory.key_manager),
)
```

Starlette and Flask have the same pair: `create_oauth_routes` / `create_oidc_routes` and `create_oauth_blueprint` / `create_oidc_blueprint`.

`transaction` is required: it gives each request its own database transaction, committed before the reply is sent. An OAuth error is a reply, so its transaction commits too, which is what keeps the revocation when a used refresh token comes back. Another exception rolls back. A backend that commits by itself (Peewee, Tortoise, plain SQL) passes `contextlib.nullcontext`.

## Token Prefixes

| Prefix | Purpose |
|--------|---------|
| `nz_session_` | Session token |
| `nz_ev_` | Email verification |
| `nz_ml_` | Magic link |
| `nz_pr_` | Password reset |
| `nz_at_` | OAuth access token |
| `nz_rt_` | OAuth refresh token |
| `nz_ac_` | OAuth authorization code |
