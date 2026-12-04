# Personal API Tokens

A personal API token lets a program call your application's API in a person's name: a script run by cron, a spreadsheet that pulls a report, a command-line tool. The person issues it, gives it a name and scopes, copies the secret once, and revokes it when they no longer need it.

Two other things look like it and don't fit:

- **A session token sent as a bearer** ([Litestar](litestar.md#api-clients-bearer-tokens)) is for a client that signs in: it lasts as long as a session. A script would have to keep a password to get a new one.
- **An OAuth client with the client credentials grant** ([OIDC](oidc.md)) acts in its own name, not a person's.

## What a Token Is

The secret is your application's prefix, then 37 random characters and a 6-character checksum: `myapp_8kQ2...`. The prefix is yours to choose, and required: a secret scanner that finds a leaked token tells by it whose it is. It must not overlap the sessions' prefix (`nz_session_`), so that a bearer is never both.

NeoZen stores the SHA-256 of the whole secret, never the secret itself, with:

- the token's name, given by its holder;
- a hint, the prefix and the first 6 random characters, to recognize it in a list;
- its scopes, your application's own names (`reports`). A scope shaped as a permission (`issue:write`, `project:*`) is one, for [permission guards](#tokens-as-permissions);
- the organization or resource it is bound to, if any;
- when it was created, when it expires (or never), when it was last used, to the minute, and when it was revoked.

The table is `api_tokens`. `neozen db upgrade`, or `run_neozen_migrations` in your Alembic `env.py` (see [Bring Your Own Model](bring-your-own-model.md)), creates it.

## Issuing a Token

Issue a token from a page of your application, behind a recent sign-in (`fresh_login_required` on Litestar): a token outlives the session that made it.

```python
from datetime import UTC, datetime, timedelta

from neozen.storage.sqlalchemy import api_token_service

PREFIX = "myapp_"


async def new_token(db, person_id: str, name: str, scopes: list[str]) -> str:
    token, secret = await api_token_service(db).issue(
        person_id,
        name,
        prefix=PREFIX,
        expires_at=datetime.now(UTC) + timedelta(days=90),
        actor_id=person_id,
        scopes=scopes,
    )
    await db.commit()
    return secret  # show it once: only its hash is kept
```

`issue(..., bound=resource("project", str(project.id)))` binds the token to one project, and `bound=organization(org_id)` to one organization: see [Tokens as Permissions](#tokens-as-permissions).

`expires_at` has no default, so that you choose: `None` is a token that never expires. `actor_id` is who issued it, for the audit log, where issuing and each revocation are written. `issue` refuses an empty prefix, a name that is empty or longer than 128 characters, a scope that is empty or has a space in it, and an expiry already past.

Your application's policy stays yours: which scopes a person may give themselves, the lifetimes you offer, how many tokens a person may have. Send an email at each new token, as GitHub does, so that someone who didn't create one finds out.

`list_tokens(person_id)` gives the tokens that still work, for a page where a person sees theirs, and `revoke(token_id, actor_id=...)` ends one. Check that the token is theirs first: `revoke` takes any id.

## Letting Tokens In on Litestar

Give the plugin the tokens, then guard the routes that take them:

```python
from litestar import Litestar, Request, get

from neozen.ext.litestar import (
    NeoZenConfig,
    NeoZenPlugin,
    api_token_required,
    api_token_subject,
)
from neozen.storage.sqlalchemy import ApiTokenServiceFactory, SessionServiceFactory

config = NeoZenConfig(
    session_service=SessionServiceFactory(session_factory, SECRET_KEY),
    subject_loader=load_user,
    api_tokens=ApiTokenServiceFactory(session_factory, prefix=PREFIX),
)


@get("/api/reports", guards=[api_token_required("reports:read")])
async def reports(request: Request) -> list[dict]:
    user = api_token_subject(request)  # loaded by your subject_loader
    ...


app = Litestar([reports], plugins=[NeoZenPlugin(config)])
```

A route with `api_token_required` takes a token with all of its scopes, sent as `Authorization: Bearer <secret>`. Then check what the holder may do, as for any request: a scope says what the token is for, not what its holder may do.

**Tokens open those routes and nothing else**, with those of `permissions_required(..., tokens=True)` below. `login_required`, the role guards, the other permission guards, the fresh-login guard, `get_current_user` and the OAuth consent ignore them. A leaked token can't change an email, add a passkey, approve an OAuth client or issue another token, even on a route where a guard was forgotten. GitHub's and Stripe's tokens work the same way.

NeoZen answers as RFC 6750 says, with a `WWW-Authenticate` header and a JSON body, and doesn't redirect to the sign-in page:

| Request | Answer |
|---|---|
| No bearer | 401, `WWW-Authenticate: Bearer` |
| An unknown, revoked or expired token | 401, `error="invalid_token"` |
| A token whose subject your `subject_loader` doesn't load (an inactive account) | 401, `error="invalid_token"` |
| A token without the route's scopes | 403, `error="insufficient_scope"`, with the scopes wanted |
| A token in the query string (`?access_token=`) | 400, `error="invalid_request"`: URLs end up in logs |

The middleware validates the token before the request has a database session, so `ApiTokenServiceFactory` opens its own to write `last_used_at`, and commits it.

**An API your own pages call too.** `api_token_required(sessions=True)` also lets a signed-in session in, without scopes, and `api_token_subject` then gives the signed-in user. Such a route takes cookies, so it must stay under your CSRF protection. A route that takes tokens only can be left out of it (`CSRFConfig(exclude=[...])`): another site can't make a browser send a bearer.

**How a bearer is read.** A bearer with your prefix is a token. One without is a session, or failing that a token, so that tokens an application stored without a prefix still work. A cookie that gives no session, such as one left from an old sign-in, doesn't hide the bearer.

## Tokens as Permissions

A scope shaped as a permission (`issue:write`, `project:*`) is one. A token does no more than its holder, nor than it was issued for: a token with `issue:*` held by someone who may only read issues can't write one; one with `reports` writes nothing.

`permissions_required(..., tokens=True)` lets a token in where the holder holds the route's permissions globally and one of the token's scopes grants each of them:

```python
from litestar import get

from neozen.ext.litestar import permissions_required


@get(
    "/api/users",
    guards=[permissions_required("user:read", tokens=True, redirect=False)],
)
async def list_users() -> list[dict]: ...
```

It decides as `AuthorizationService.decide` does, through the same `decide`, with the roles and the `policies` of the configuration. A signed-in session still gets in as before, so the route stays under your CSRF protection. A bearer that is no token gets a 401. A token gets a 403 when the token's scopes lack a permission (`insufficient_scope`), or the holder lacks it.

Where the route acts on a resource, the handler checks it, with the token's grant:

```python
from litestar import Request, post

from neozen.ext.litestar import api_token_grant, api_token_required, api_token_subject


@post(
    "/api/projects/{project_id:int}/issues",
    guards=[api_token_required(sessions=True)],
)
async def open_issue(request: Request, project_id: int) -> dict:
    holder = api_token_subject(request)  # the token's holder, or the signed-in user
    project = await load_project(project_id)
    await authorization.require_permission(
        holder.id,
        "issue:write",
        resource=project,
        token=api_token_grant(request),  # None when a session let the request in
    )
    ...
```

A list passes the grant on too: `permitted(..., token=api_token_grant(request))` lists only the rows the token may reach.

**A bound token.** A token bound to a project or an organization acts there only. The check counts the holder's global roles and those held in that place, and refuses a resource elsewhere with the reason "outside the token's place". Where no place is named, it is refused: by `permissions_required` (`insufficient_scope`) and by `AuthorizationService` for a check without scopes, or for a resource whose class has no `scopes_of`. Check it in the handler, as above, where the resource names its place.

`token_grant(token)`, from `neozen.core.api_tokens`, gives the same `TokenGrant` from a token you validated yourself, for `decide` and `AuthorizationService`.

## Other Frameworks

Validate the token in your own check, and refuse the request on `ApiTokenError`:

```python
from neozen.core.api_tokens import ApiTokenError, token_scopes

tokens = ApiTokenServiceFactory(session_factory, prefix=PREFIX)


async def token_holder(authorization: str | None, *scopes: str):
    secret = (authorization or "").removeprefix("Bearer ")
    try:
        token = await tokens.validate(secret)
    except ApiTokenError:
        return None  # 401
    if not set(scopes) <= token_scopes(token):
        return None  # 403
    return await load_user(token.subject_id)  # None for an inactive account
```

Keep tokens away from the rest of your application as the Litestar extension does: the routes that take them take nothing else, and your other checks don't read the header.

## When Tokens End

A token ends when it expires, when it is revoked, and in these cases:

- **The person leaves.** Deactivating them in the admin console or over SCIM (an update to `active: false`, or a delete) revokes their tokens with their sessions, and reactivating them brings none back. If you deactivate people in your own code, call `end_api_tokens(db, person_id)` there. A token whose subject your `subject_loader` doesn't load is refused in any case.
- **Their password is reset, or their account recovered.** Whoever reset it may have made a token. The services take the tokens, and revoke them with the sessions:

    ```python
    tokens = ApiTokenServiceFactory(session_factory, prefix=PREFIX)
    resets = PasswordResetService(
        ..., sessions=session_service, api_tokens=tokens, oauth_tokens=None
    )
    recovery = AccountRecoveryService(
        ..., sessions=session_service, api_tokens=tokens, oauth_tokens=None
    )
    # An OAuth provider passes oauth_tokens=OAuthTokenRevokerFactory(session_factory).
    ```

    Both are required: `api_tokens=None` says that you issue none, and a reset then leaves any token working.

A password changed by its owner, or by a directory over SCIM, leaves the tokens alone: a script shouldn't stop because its owner changed their password. Remind the person on that page that their tokens still work.

`neozen db purge` deletes the expired and revoked tokens.

## Command Line and Console

```bash
neozen token issue --subject <id> --name backups --prefix myapp_ --scope reports:read --expires-in 90
neozen token list --subject <id>
neozen token revoke <token-id>
```

`issue` prints the secret alone on standard output, once, and what it issued on standard error. Without `--expires-in`, the token never expires.

The admin console lists every token that still works under Settings → API Tokens, with its holder, when it expires (those that never do are flagged) and when it was last used. A person's page has their tokens in a tab. An admin revokes one, or all of a person's, and the audit log names them. The console issues none: that would be acting as someone else.

## Moving Tokens from Your Application

If your application stored the SHA-256 of each token, its tokens move as they are, with or without a prefix: insert a row per token in `api_tokens`, with the hash, a name, a hint and the dates, and its scopes separated by spaces. Your users keep their tokens. Tokens without a prefix are tried after sessions, so keep issuing new ones with a prefix.

The checksum isn't checked: tokens from elsewhere don't have NeoZen's. Every token is looked up by its hash, in a unique index.

## What NeoZen Doesn't Do

- **No rate limit on failed tokens.** A token has at least 220 random bits, so it can't be guessed, and looking up a hash in an index leaks nothing through timing.
- **No scopes of NeoZen's** besides permissions, no IP restrictions, and no warning before a token expires.
- **No permission guards for tokens on Starlette and Flask**: pass `token_grant(token)` to `AuthorizationService` in your check.
- **No key in the hash.** Against someone who reads the table, a key adds nothing to 220 random bits, and changing it would end every token.
