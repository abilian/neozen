# Session Management Reference

**Module**: `neozen.core.session.service`

## SessionService

```python
from datetime import timedelta

from neozen.core.session.service import SessionService

service = SessionService(
    storage=session_repo,
    hash_key="your-secret-key",
    token_prefix="nz_session_",
    lifetime=timedelta(days=7),  # 7 days at most
    inactivity_timeout=None,  # no inactivity timeout
    max_sessions_per_subject=None,  # unlimited
)
```

In production, set `max_sessions_per_subject` to 5–10: enough for a user's devices, while a stolen password can't open sessions without limit. When a subject reaches the limit, signing in again ends its oldest session. With `1`, signing in ends the subject's previous session: one device at a time. `SessionServiceFactory` and `session_service()` take it too.

### Methods

| Method | Description | Returns |
|--------|-------------|---------|
| `create_session(subject_id, *, ip_address, user_agent)` | Start a new session | Plaintext token |
| `validate_session(token, *, update_activity)` | Verify token, check expiry | Session record |
| `revoke_session(token_hash)` | Revoke by hash | None |
| `revoke_session_by_token(token)` | Revoke by plaintext token | None |
| `revoke_all_sessions(subject_id, *, except_token_hash)` | Revoke all for subject, but one | Count revoked |
| `list_sessions(subject_id, *, include_expired, include_revoked)` | List sessions | List of sessions |

### Exceptions

- `SessionNotFoundError` -- token not in storage
- `SessionExpiredError` -- session past expiration
- `SessionRevokedError` -- session was revoked

## SessionServiceFactory

This convenience wrapper manages the database session lifecycle:

```python
from datetime import timedelta

from neozen.storage.sqlalchemy import SessionServiceFactory

factory = SessionServiceFactory(
    session_factory,
    secret_key,
    lifetime=timedelta(days=30),  # at most 30 days after sign-in
    inactivity_timeout=timedelta(days=1),  # ends after a day without use
)

# Create
token = await factory.create_session("user_123", ip_address="1.2.3.4")

# Validate
session = await factory.validate_session(token)

# Revoke
await factory.revoke_session_by_token(token)
await factory.revoke_all_sessions("user_123")
```

## When Sessions End

Besides expiry and sign-out, a subject's sessions end when its credentials or its account change:

- A password reset (`PasswordResetService`) or an account recovery (`AccountRecoveryService`) revokes every session. Both take the session service as `sessions`.
- A signed-in password change keeps the current session and revokes the others: call `logout_other_sessions` from the Litestar, Starlette or Flask adapter, in the request that changes the password. The current session then stands for the new password.
- A session signed in through an adapter's `login_user` keeps a digest of the password hash its sign-in checked (`password_stamp`), when the subject has a `hashed_password`. Once the subject's hash differs, the session lets nobody in, even one created after the change revoked the others: a sign-in that checked the old password while the reset ran. A first sign-in after a change of hasher settings stores the hash anew, which ends the subject's other sessions once.
- The admin console revokes every session when it deactivates a subject or changes its own admin's password.
- Your own code that changes a password hash or `is_active` calls `revoke_all_sessions(subject_id)` itself.

## Session Model

| Field | Type | Description |
|-------|------|-------------|
| `token_hash` | str | HMAC-SHA256 hash (primary key) |
| `subject_id` | str | Authenticated subject |
| `ip_address` | str \| None | Client IP at creation |
| `user_agent` | str \| None | Client user agent |
| `created_at` | datetime | Session start |
| `expires_at` | datetime | Expiration time |
| `last_activity_at` | datetime | Last request |
| `revoked_at` | datetime \| None | Revocation time |
| `password_stamp` | str \| None | Digest of the password hash the sign-in checked |

## Expiry

A session has a lifetime, the longest it lasts after sign-in (7 days by default), and optionally an inactivity timeout (none by default):

- **Without a timeout**, a session expires its lifetime after sign-in, however much it is used.
- **With one**, a session unused for the timeout expires. It starts with the timeout, and each validated request extends it to the timeout from now, never beyond the lifetime after sign-in. A 30-day lifetime with a 1-day timeout ends after a day without requests, and after 30 days whatever the use.

`SessionService` and `SessionServiceFactory` take them as `lifetime` and `inactivity_timeout` (`timedelta`). A request is a use only through `validate_session()` with `update_activity=True`, which the adapters' middleware does.

The cookie of a remembered sign-in (`remember=True`) lasts as long as the session's lifetime, so the browser keeps it as long as the server keeps the session; without `remember`, it ends when the browser closes. The adapters' `cookie_max_age` (a `timedelta`; on Flask, `NEOZEN_COOKIE_MAX_AGE`, a `timedelta` or seconds) sets a shorter one. The cookie is set at sign-in and not refreshed, so it can't follow the inactivity timeout: the server enforces that.

The `[session]` section of `neozen.toml` (`lifetime`, `sliding_window`) is read by nothing yet: pass the values to the factory.

## Token Format

Session tokens use the standard NeoZen token format:

- Prefix: `nz_session_`
- 37 random characters + 6-char CRC32 checksum
- Only the HMAC-SHA256 hash is stored
