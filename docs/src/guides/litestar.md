# Litestar Integration

NeoZen provides a Litestar plugin at `neozen.ext.litestar` with middleware-based session management, guards, and async helpers.

## Setup

```python
from litestar import Litestar, Request, get
from litestar.middleware.session.server_side import ServerSideSessionConfig
from litestar.stores.memory import MemoryStore
from neozen.ext.litestar import (
    NeoZenConfig,
    NeoZenPlugin,
    get_current_user,
    login_required,
    login_user,
    logout_user,
)
from neozen.storage.sqlalchemy import SessionServiceFactory, create_subject_loader

session_service = SessionServiceFactory(session_factory, SECRET_KEY)

neozen_config = NeoZenConfig(
    session_service=session_service,
    subject_loader=create_subject_loader(session_factory),
    cookie_secure=False,  # Set True in production
    login_path="/login",
)

session_config = ServerSideSessionConfig(key="session", max_age=86400 * 7)

app = Litestar(
    route_handlers=[...],
    plugins=[NeoZenPlugin(neozen_config)],
    middleware=[session_config.middleware],
    stores={"sessions": MemoryStore()},
)
```

The session cookie is `neozen_session` by default, `Secure`, `HttpOnly`, `SameSite=Lax`, with path `/` and no domain. Those defaults are what the `__Host-` prefix requires, so `cookie_name="__Host-myapp_session"` is enough to get a cookie no subdomain can set or read. Setting `cookie_domain`, a `cookie_path` other than `/`, or `cookie_secure=False` makes the browser drop a `__Host-` cookie.

## Login

```python
from litestar import post
from litestar.response import Redirect


@post("/login")
async def login_submit(request: Request) -> Response:
    form = await request.form()
    email = str(form.get("email", "")).lower()
    password = str(form.get("password", ""))

    async with session_factory() as db_session:
        repo = SubjectRepository(session=db_session)
        try:
            subject = await repo.get_one_by(email=email)
            valid, _ = hasher.verify_and_update(password, subject.hashed_password)
            if valid:
                response = Redirect(path="/dashboard")
                await login_user(request, response, subject)
                return response
        except DoesNotExist:
            pass

    flash(request, "Invalid email or password", "error")
    return render_template(request, "login.html", {"current_user": None})
```

## Protected Routes

```python
@get("/dashboard", guards=[login_required()])
async def dashboard(request: Request) -> Response:
    user = await get_current_user(request)
    return render_template(request, "dashboard.html", {"current_user": user})
```

A visitor who isn't signed in is redirected to `login_path`, with the page they asked for in `next`. Your login handler sends them back there once signed in: pass `next` through `neozen.web.auth.redirects.local_path` first, which keeps it only if it is a path on this site, or the login page becomes an open redirect. With `redirect=False` (on `login_required`, `roles_required` and `permissions_required`), for an API, they get a 401 instead. To handle it differently, register your own exception handler for `AuthenticationRequiredError`: it takes precedence over the plugin's.

For a sensitive action, `fresh_login_required` also wants the session to have started recently (15 minutes by default, `max_age=` to change it), and sends an older one to sign in again, then back. Your login page must then let a signed-in user sign in again rather than redirect them away:

```python
@post("/settings/delete", guards=[fresh_login_required(max_age=timedelta(minutes=20))])
async def delete_account(request: Request) -> Redirect: ...
```

## Admin Guard

```python
from litestar.connection import ASGIConnection
from litestar.handlers import BaseRouteHandler
from litestar.exceptions import NotAuthorizedException


def admin_required():
    async def guard(connection: ASGIConnection, _: BaseRouteHandler) -> None:
        user = await get_current_user(connection)
        if not user:
            raise NotAuthorizedException("Admin access required")
        roles = await get_subject_roles(session_factory, user.id)
        if "admin" not in roles:
            raise NotAuthorizedException("Admin access required")

    return guard


@get("/admin", guards=[login_required(), admin_required()])
async def admin_dashboard(request: Request) -> Response: ...
```

## Logout

```python
@post("/logout")
async def logout_submit(request: Request) -> Response:
    response = Redirect(path="/")
    await logout_user(request, response)
    return response
```

## Changing a Password

After the signed-in user sets a new password, end their other sessions, so a stolen one stops working. The current session stays, and stands for the password of the subject you pass, as this request stored it; call it in the request that changes the password, or the current session ends too, as any session does when the password it was signed in with changes:

```python
from neozen.ext.litestar import get_current_user, logout_other_sessions


@post("/account/password", guards=[login_required()])
async def change_password(request: Request, data: PasswordForm) -> Redirect:
    user = await get_current_user(request)
    ...  # check the current password, store the new hash on `user`
    await logout_other_sessions(request, user)
    return Redirect(path="/account")
```

A password reset through `PasswordResetService`, or an account recovery through `AccountRecoveryService`, ends every session of the subject by itself.

## API Clients (Bearer Tokens)

An API client signs in once, gets a session token and sends it on each request as `Authorization: Bearer <token>`. It is the same session a browser holds in its cookie: guards, `get_current_user` and expiry work the same way. With an inactivity timeout (`SessionServiceFactory(inactivity_timeout=...)`), each request extends the session, so there is no refresh token. When a request has both, the cookie wins.

Pass `None` as the response to `login_user`: it sets no cookie and returns the token.

```python
@post("/api/login")
async def api_login(request: Request, data: LoginSchema) -> dict[str, str]:
    subject = await authenticate(data.email, data.password)
    if subject is None:
        raise NotAuthorizedException("Invalid email or password")
    return {"token": await login_user(request, None, subject)}


@post("/api/logout", guards=[login_required(redirect=False)])
async def api_logout(request: Request) -> Response:
    response = Response(content=None, status_code=204)
    await logout_user(request, response)  # revokes the bearer token's session
    return response
```

Use `login_required(redirect=False)` on API routes, so a missing or expired token gets a 401. A request authenticated by a header can't be forged by another site, so leave the API out of Litestar's CSRF middleware: `CSRFConfig(..., exclude=["/api"])`.

For a script or a tool that calls your API without signing in, a person issues a [personal API token](api-tokens.md) instead: it lasts as long as they choose, and it opens only the routes guarded with `api_token_required`.

## Login Throttling and Lockout

Two defenses can run together, both on a `RateLimitStore`. Use `SQLAlchemyRateLimitStore` when the app runs in several processes, `InMemoryRateLimitStore` otherwise.

- **Per address**: `rate_limit_guard` on the login route refuses an address after too many failed attempts (429). The handler reports each outcome with `report_login`: a success doesn't count, and an attempt not reported as one counts as a failure. `NeoZenPlugin` records the outcome after the handler, so the guard needs it. It stops one machine guessing fast, but also every user behind a shared NAT.
- **Per account**: `LockoutManager` locks an account after consecutive failures, whatever address they come from. It stops a password spray spread over many addresses. NeoZen's factors don't call it: the login handler does.

```python
from neozen.core.security import (
    LockoutConfig,
    LockoutManager,
    RateLimitConfig,
    RateLimiter,
)
from neozen.ext.litestar import rate_limit_guard, report_login
from neozen.storage.sqlalchemy.security_repositories import SQLAlchemyRateLimitStore

store = SQLAlchemyRateLimitStore(session_factory)
per_address = RateLimiter(RateLimitConfig(max_attempts=20, by_subject=False), store)
# Ten consecutive failures lock the account for 30 minutes.
lockout = LockoutManager(
    LockoutConfig(max_failed_attempts=10, progressive=False), store
)


@post("/api/login", guards=[rate_limit_guard(per_address, action="login")])
async def api_login(request: Request, data: LoginSchema) -> dict[str, str]:
    email = data.email.lower()  # unknown addresses lock like known ones
    if (await lockout.is_locked(email)).is_locked:
        raise TooManyRequestsException
    subject = await authenticate(email, data.password)
    report_login(request, success=subject is not None)
    if subject is None:
        await lockout.record_failed_attempt(email)
        raise NotAuthorizedException("Invalid email or password")
    await lockout.record_success(email)
    return {"token": await login_user(request, None, subject)}
```

Check the lock before the password, so a locked account refuses the right password too. Key the lockout by the address the client sent rather than by subject: an unknown address then behaves like a known one, so the response doesn't tell which accounts exist. When a lock ends, failures count from zero again. With `progressive=True` (the default) each lock since the last successful sign-in is twice as long as the one before, up to `max_lockout_duration`. `lockout.unlock(email)` ends a lock early.

## CSRF Protection

NeoZen's session cookie is `SameSite=Lax`, which stops most cross-site form posts but not all of them (older browsers, `SameSite=None` deployments). The plugin doesn't own your login, logout or settings forms, so turn on Litestar's CSRF middleware:

```python
from litestar.config.csrf import CSRFConfig

app = Litestar(..., csrf_config=CSRFConfig(secret=SECRET_KEY, cookie_secure=True))
```

With Litestar's template engine, put `{{ csrf_input | safe }}` in each form; HTMX and JavaScript send the token in the `x-csrftoken` header instead. The OAuth consent form is the exception: NeoZen protects it itself, with a `consent_token` (see [Consent Form](oidc.md#consent-form)).

## Security Headers

NeoZen doesn't set headers on your app's responses. Behind HTTPS, send at least `Strict-Transport-Security` (usually from the reverse proxy), and `Content-Security-Policy: frame-ancestors 'none'` on the sign-in and account pages, so another site can't frame them (clickjacking). A full Content Security Policy depends on your templates and scripts.

## Behind a Reverse Proxy

NeoZen's rate limiting and session records use the address of the peer that connected, and ignore `X-Forwarded-For` and `X-Real-IP`: any client can send those. Behind a reverse proxy, let the server replace the peer address with the forwarded one, from the proxy's address only: with uvicorn, `--proxy-headers --forwarded-allow-ips=<proxy address>`.

## Direct Factor Wiring

If you own your User model and don't want to use NeoZen's middleware, you can wire factors directly:

```python
from neozen.core.factors.password import create_password_factor
from neozen.core.identifiers.email import create_email_identifier

# In your login handler:
identifier = create_email_identifier(my_user_repo_adapter)
factor = create_password_factor(identifier, my_user_repo_adapter, hasher)
user = await factor.authenticate({"identifier": email, "password": password})
```

See [Bring Your Own Model](bring-your-own-model.md) for details.

## Demo Application

A complete Litestar demo is at `demos/litestar/` in the repository.
