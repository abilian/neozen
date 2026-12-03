# Bring Your Own Model

NeoZen's factors and identifiers use generic protocols. If your application has a User model (e.g., an SQLAlchemy model from Advanced Alchemy), you don't need to inherit from NeoZen's base classes. You just need to satisfy the structural interface.

## The Problem

NeoZen's `PasswordFactor` is generic:

```python
class PasswordFactor[S: PasswordSubjectModel]:
    def __init__(
        self,
        identifier: IdentifierProtocol[S],
        subject_storage: PasswordSubjectStorage[S],
        hasher: PasswordHasherProtocol,
    ) -> None: ...
```

If your `User` class doesn't inherit from `PasswordSubjectModel`, type checkers complain even though it has all the right fields.

## Solution: Factory Functions

NeoZen provides factory functions that accept `Any`-typed storage, so you don't need `type: ignore`:

```python
from neozen.core.identifiers.email import create_email_identifier
from neozen.core.factors.password import create_password_factor


# Your model -- no NeoZen inheritance needed
class User:
    id: str
    email: str
    hashed_password: str | None
    is_active: bool


# Your repository adapter
class UserRepoAdapter:
    async def get_one_by(self, **filters) -> User:
        # Wrap your ORM query
        ...

    async def update_obj(self, obj: User, **data) -> User:
        for k, v in data.items():
            setattr(obj, k, v)
        return obj

    async def swap(self, obj: User, field: str, expected, value) -> bool:
        # One conditional UPDATE: set `field` to `value` where the row still
        # holds `expected` (NULL for None); True if it matched a row, then
        # set it on `obj` too. A sign-in stores a rehashed password this way,
        # so a password changed meanwhile isn't overwritten.
        ...

    # Other methods can raise NotImplementedError if unused


# Wire it up -- no type: ignore needed
adapter = UserRepoAdapter()
identifier = create_email_identifier(adapter)
factor = create_password_factor(identifier, adapter, hasher)

user = await factor.authenticate({
    "identifier": "alice@example.com",
    "password": "secret",
})
```

## Required Fields

Your model must structurally match these fields:

### For `EmailIdentifier`

| Field | Type | Used For |
|-------|------|----------|
| `email` | `str` | Lookup by email |
| `id` | `str` | Subject identifier |

### For `PasswordFactor`

| Field | Type | Used For |
|-------|------|----------|
| `hashed_password` | `str \| None` | Password verification |
| `is_active` | `bool` | Refuse disabled accounts |
| `id` | `str` | Subject identifier |

If your flag has another name, pass `active_attribute="active"` to `create_password_factor` (or `None` to skip the check). A disabled account gets the same `InvalidCredentialsError`, after the same hashing work, as a wrong password.

### Existing bcrypt hashes

`PasswordHash.recommended()` knows Argon2id only and raises `UnknownHashError` on a bcrypt hash. To take over a user base hashed with bcrypt, install `neozen[password]` (which brings pwdlib's bcrypt support) and list both hashers, Argon2id first:

```python
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher

hasher = PasswordHash((Argon2Hasher(), BcryptHasher()))
factor = create_password_factor(identifier, adapter, hasher)
```

New hashes are Argon2id. A bcrypt hash still verifies, and a successful sign-in rewrites it as Argon2id through `update_obj`. Until every account has signed in once, an unknown identifier (which burns an Argon2id hash) and a bcrypt account do not cost the same time; write new passwords as Argon2id from the start so the bcrypt population only shrinks.

### Flask-Security hashes

Flask-Security-Too doesn't hash the password itself: it normalizes it (NFKD by default), hashes it with HMAC-SHA512 keyed by `SECURITY_PASSWORD_SALT`, and hashes the result with argon2 or bcrypt. `FlaskSecurityHasher` repeats those steps, so your users keep their passwords:

```python
from neozen.core.crypto import FLASK_SECURITY_MARKER, FlaskSecurityHasher

hasher = PasswordHash((Argon2Hasher(), FlaskSecurityHasher(salt)))
factor = create_password_factor(identifier, adapter, hasher)
```

Pass the app's `SECURITY_PASSWORD_SALT`, and `normalize_form=` if you changed `SECURITY_PASSWORD_NORMALIZE_FORM`. bcrypt hashes need `neozen[password]`.

A Flask-Security argon2 hash looks like a native one, so the hasher only claims hashes that start with `FLASK_SECURITY_MARKER` (`$fsx$`). Store each imported hash as `FLASK_SECURITY_MARKER + user.password`. A successful sign-in rewrites it as a plain Argon2id hash, and `FlaskSecurityHasher` never makes new hashes. To see how many accounts still need the salt:

```sql
SELECT count(*) FROM subjects WHERE hashed_password LIKE '$fsx$%';
```

At zero, you can drop `SECURITY_PASSWORD_SALT` and `FlaskSecurityHasher`. Until then, the timing difference described for bcrypt above applies to these accounts too.

NeoZen's admin console doesn't read these hashes: it has no setting for the salt, so it refuses an admin whose hash is still `$fsx$` as it refuses a wrong password. Sign in once through your application, which rewrites the hash, or set a new password, before using the console.

### For `TOTPFactor`

| Field | Type | Used For |
|-------|------|----------|
| `totp_secret` | `str \| None` | TOTP secret storage |
| `totp_enabled` | `bool` | Whether TOTP is active |
| `id` | `str` | Subject identifier |

## Repository Protocol

You only need to implement the methods that your factor actually calls. NeoZen provides split protocols to make this explicit:

```python
from neozen.core.repository import (
    ReadableRepositoryProtocol,
    WritableRepositoryProtocol,
)


# PasswordFactor only needs these:
class MinimalAdapter:
    async def get_one_by(self, **filters) -> User:
        """Required: lookup user by email."""
        ...

    async def update_obj(self, obj: User, **data) -> User:
        """Required: update hashed_password after hash upgrade."""
        ...
```

### Which Methods Each Factor Uses

| Factor | `get_one_by` | `update_obj` | `create` | `get_many_by` | `count` | `exists` | `delete` |
|--------|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| PasswordFactor | Yes | Yes | -- | -- | -- | -- | -- |
| TOTPFactor | Yes | Yes | -- | -- | -- | -- | -- |
| MagicLinkFactor | -- | -- | Yes | -- | Yes* | -- | -- |

*Via the token repository.

## Dependency Injection with Dishka

If your app uses [dishka](https://dishka.readthedocs.io/), NeoZen ships dishka providers. `SQLAlchemyProvider` supplies the engine, one session per request and a `RepositoryProtocol[Model]` for any mapped model. The session doesn't commit for you: commit what you mean to keep. Anything uncommitted is rolled back when the request scope closes. The identifier providers build on it:

```python
import dishka
from sqlalchemy.ext.asyncio import AsyncSession

from neozen.core.identifiers import EmailIdentifierProvider, IdentifierProtocol
from neozen.storage.sqlalchemy import SQLAlchemyProvider, Subject

container = dishka.make_async_container(
    SQLAlchemyProvider("postgresql+asyncpg://localhost/app"),
    EmailIdentifierProvider(),
)

async with container() as request:
    identifier = await request.get(IdentifierProtocol[Subject])
    subject = await identifier.get_by_identifier("ada@example.com")
    ...
    await (await request.get(AsyncSession)).commit()
```

The email, username and phone providers all provide `IdentifierProtocol[M]` for any model, so register only one of them per container (or per dishka component).

For the OAuth authorization endpoint, build it from your configuration with `NeoZenFactory.create_authorization_endpoint(...)` (see the [configuration reference](../reference/configuration.md#oauth-server)) inside a provider you write, passing it the repositories from `SQLAlchemyProvider`.

## Keeping Your Own User Table

The factory functions above let factors and identifiers work on your model. NeoZen's SQLAlchemy storage is another matter: the tables for sessions, role assignments, group memberships, audit log, login attempts, lockouts, social accounts, and verification, reset and magic-link tokens all have a foreign key to `subjects.id`. To use them, every user of your application must be a NeoZen subject.

That doesn't mean giving up your user table. Identity and access is a separate domain: NeoZen's `Subject` is the person as someone who signs in (email, password hash, verified and active flags, sessions, roles), and your `User` is the same person as your product sees them (a name, a tenant, preferences). Keep the two apart, and store the subject's id in your table:

```python
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from neozen.storage.sqlalchemy.models import Subject


class AppBase(DeclarativeBase):
    """Your application's metadata; NeoZen's tables are not in it."""


class User(AppBase):
    __tablename__ = "users"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    subject_id: Mapped[str] = mapped_column(
        ForeignKey(Subject.id, ondelete="CASCADE"), unique=True
    )
    account_id: Mapped[str] = mapped_column(String(64))
    last_seen_at: Mapped[datetime | None]
```

- **Each fact has one owner.** Email, password hash, email verification and the active flag live in `subjects`, and nowhere else: sign-in, password changes and lockouts read and write them there. Your table keeps what NeoZen doesn't know about.
- **Your ids stay yours.** `users.id` keeps its type (a UUID here, an integer elsewhere); only `subject_id` follows NeoZen's. Using the subject's id as your primary key would tie your ids, and every foreign key to them, to NeoZen's string ids.
- **One place crosses the boundary.** Your subject loader turns the signed-in subject into your `User`, so `get_current_user` gives your handlers your model. Going the other way, NeoZen's calls take the subject: `login_user(request, response, subject)`, and `user.subject_id` for role checks. Keep both directions in one module, and the rest of your code never imports NeoZen's `Subject`.

  ```python
  async def load_user(subject_id: str) -> User | None:
      async with session_factory() as db:
          return await db.scalar(select(User).where(User.subject_id == subject_id))


  neozen_config = NeoZenConfig(session_service=..., subject_loader=load_user)
  ```

- **Migrate NeoZen's tables from your own Alembic `env.py`.** Your foreign key points into NeoZen's tables, so NeoZen's migrations run first. Call `run_neozen_migrations(connection)` before your own, and `alembic upgrade head` does both, on the database your `env.py` already knows. Hide NeoZen's tables from your autogenerate, or it proposes to drop them:

  ```python
  from neozen.storage.sqlalchemy.schema import (
      exclude_neozen_tables,
      run_neozen_migrations,
  )

  with engine.connect() as connection:
      context.configure(
          connection=connection,
          target_metadata=target_metadata,
          include_name=exclude_neozen_tables,
      )
      with context.begin_transaction():
          run_neozen_migrations(connection)
          context.run_migrations()
  ```

  NeoZen's revision lives in its own `neozen_alembic_version` table, so `alembic_version` stays yours, and the migrations ship in the package. Inside `begin_transaction()`, both run in one transaction where the database allows it (PostgreSQL does). Without an Alembic setup of your own, run `neozen db upgrade --database <url>` (or `upgrade_schema(url)`) in your deploy step instead; `upgrade_schema` can't be called from an `env.py`.

  Your Alembic doesn't know NeoZen's chain; it only runs it. So:
  - NeoZen's chain always runs to its head before yours starts. A migration of yours can't name a NeoZen revision it needs (no `depends_on`).
  - `alembic upgrade --sql` (offline mode) emits nothing for NeoZen's tables, since they need a live connection.
  - `alembic downgrade`, `history`, `current` and `check` see only your revisions; NeoZen's history stays in `neozen_alembic_version`.

- **Changing a password or the active flag in your code ends the subject's sessions too.** NeoZen's paths do it (a password reset, the admin console), but they can't see your writes to `subjects`: call `revoke_all_sessions(user.subject_id)` on your session service after them, or a deactivated account keeps the sessions it has.
- **Emails are stored in lowercase.** `subjects.email` lowercases what is written to it and what it is compared with, so lookups ignore case and two subjects can't differ only by it. Lowercase the addresses you import if you compare them yourself.
- **Nothing deletes expired sessions, tokens and codes on its own.** Run `neozen db purge` on a schedule (cron, a Kubernetes CronJob), or call `purge_expired(session, before)` from `neozen.storage.sqlalchemy.purge` in a job of yours and commit.
- **Deleting a subject deletes its sessions, role assignments and your row.** On SQLite, only with `PRAGMA foreign_keys=ON`. The foreign key is the one link between the two models in the database; an application that keeps them in separate databases drops it and reacts to the deletion instead.

Roles can follow your tenants: `assign_role(user.subject_id, "editor", scope=organization(account_id))` gives a role in one account, and `has_permission(user.subject_id, "project:write", scopes=[organization(project.account_id)])` checks it, the account's id coming from the project's row. NeoZen stores the id and knows nothing else about it. For members, owners who can't all leave, and invitations, use [organizations](organizations.md), linked to your table. Filtering your queries by tenant stays with you: NeoZen decides who may do what and never looks at the rows.
