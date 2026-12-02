# Flask Integration

NeoZen provides a Flask extension at `neozen.ext.flask` that handles session management, login/logout helpers, and route protection.

## Setup

```python
from flask import Flask
from neozen.ext.flask import (
    NeoZen,
    current_user,
    login_required,
    login_user,
    logout_user,
)
from neozen.storage.sqlalchemy import SessionServiceFactory, create_subject_loader

app = Flask(__name__)
app.secret_key = "change-me-in-production"

# Database (see Installation guide)
engine, session_factory = create_database("data/app.db")

# Session service
session_service = SessionServiceFactory(session_factory, app.secret_key)

# NeoZen extension
neozen = NeoZen(app, session_service=session_service)
neozen.subject_loader(create_subject_loader(session_factory))
```

`create_subject_loader` gives NeoZen's subjects. A loader of your own returns your user class, which needs `is_authenticated`: give it `UserMixin`, as below. Without it, `@login_required` raises `AttributeError`.

## Login

```python
from neozen.ext.flask import UserMixin
from neozen.web.auth.redirects import local_path


class User(UserMixin):
    def __init__(self, id, email, hashed_password, **kwargs):
        self.id = id
        self.email = email
        self.hashed_password = hashed_password


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form["email"].lower()
        password = request.form["password"]

        user = User.get_by_email(email)
        if user and user.check_password(password):
            login_user(user, remember=True)
            # Back to the page that sent them here; a path on this site only.
            return redirect(
                local_path(request.args.get("next")) or url_for("dashboard")
            )

        flash("Invalid email or password", "error")

    return render_template("login.html")
```

The protected pages send a visitor here with the page they asked for in `next`. Pass it through `neozen.web.auth.redirects.local_path` before redirecting to it, as above: it returns the value only if it is a path on this site, so `next=https://evil.test` can't make your login page an open redirect.

## Protected Routes

```python
@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=current_user)
```

The decorators work on `async def` views too. For a sensitive action, `fresh_login_required` also wants the session to have started recently (15 minutes by default, `max_age=` to change it), and sends an older one to sign in again:

```python
@app.route("/settings/password", methods=["POST"])
@fresh_login_required
def change_password(): ...
```

API clients get the same JSON from every adapter: `{"error": "unauthorized", "detail": ...}` with a 401, and `{"error": "forbidden", "detail": ...}` with a 403 (with Flask, `roles_required` and `permissions_required` call `abort(403)`, so your 403 error handler decides).

## Logout

```python
@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    return redirect(url_for("index"))
```

## Running Code at Sign-in and Sign-out

`login_user` and `logout_user` send the blinker signals `user_logged_in` and `user_logged_out`, as Flask-Login does, with the application as sender. They are sent in the request, so a receiver can use `flask.session`, and after the session is created or revoked. Receivers get `user`, `ip_address` and `user_agent` as keyword arguments:

```python
from flask import session
from neozen.ext.flask import user_logged_in


@user_logged_in.connect_via(app)
def on_login(sender, *, user, ip_address, **extra):
    session.pop("cart", None)  # keys that belonged to the previous user
    record_login(user, ip_address)  # last_login_at, login_count: the application's
```

NeoZen doesn't keep login statistics on the subject: a receiver like this one does, in the application's own user table.

## Changing a Password

After the signed-in user sets a new password, end their other sessions, so a stolen one stops working. The current session stays, and stands for the password of the subject you pass, as this request stored it; call it in the request that changes the password, or the current session ends too, as any session does when the password it was signed in with changes:

```python
from neozen.ext.flask import current_user, logout_other_sessions


@app.route("/account/password", methods=["POST"])
@login_required
def change_password():
    ...  # check the current password, store the new hash on `current_user`
    logout_other_sessions(current_user)
    return redirect(url_for("account"))
```

A password reset through `PasswordResetService`, or an account recovery through `AccountRecoveryService`, ends every session of the subject by itself.

## Threads and the Event Loop

NeoZen's services are async; Flask is not. `run_sync` bridges the two: it runs a coroutine on NeoZen's event loop, one per process in a background thread, and waits for the result. The adapter uses it for you on every request. Use it in your views, CLI commands and background jobs:

```python
from neozen.ext.flask import run_sync


@app.route("/team/<subject_id>/promote", methods=["POST"])
@roles_required("admin")
def promote(subject_id):
    run_sync(roles.assign_role(subject_id, "editor"))
    return redirect(url_for("team"))
```

Because every coroutine runs on that one loop, an async engine with a connection pool works from any number of threads: a threaded server, or a job queue's worker threads (Dramatiq, RQ, Celery). Database connections belong to the loop that opened them, which is always NeoZen's.

- **Write `def` views, not `async def` ones, to call NeoZen.** Flask runs each `async def` view on a new event loop, where a pooled connection opened on NeoZen's loop fails. The decorators accept both kinds of view.
- **A coroutine doesn't see Flask's request context.** It runs in NeoZen's thread: read `request`, `g` or `session` in the view and pass the values as arguments. An async subject loader can't use `flask.g` or Flask-SQLAlchemy's session; make it a plain function instead.
- **Forking servers.** Each process gets a loop, started on its first `run_sync` call, so gunicorn's `--preload` is fine. As with any SQLAlchemy engine, don't use one in the master before forking; if you do, call `engine.dispose(close=False)` in gunicorn's `post_fork` hook.
- **Shutdown.** The loop's thread is a daemon and stops with the process. For a clean close of the pool, call `run_sync(engine.dispose())` at exit.

The adapter exports `run_sync` from `neozen.core.sync`, which imports nothing of Flask: synchronous code that doesn't run under Flask, such as a sync handler of another framework, imports it from there.

## CSRF Protection

NeoZen's session cookie is `SameSite=Lax`, which stops most cross-site form posts but not all of them (older browsers, `SameSite=None` deployments). The extension doesn't own your login, logout or settings forms, so protect them with your framework's CSRF support. For Flask, that's [Flask-WTF](https://flask-wtf.readthedocs.io/en/stable/csrf/):

```python
from flask_wtf import CSRFProtect

CSRFProtect(app)  # every POST must now carry the token
```

```html
<form method="post" action="/login">
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  ...
</form>
```

The OAuth consent form is the exception: NeoZen protects it itself, with a `consent_token` (see [Consent Form](oidc.md#consent-form)).

## Security Headers

NeoZen doesn't set headers on your app's responses. Behind HTTPS, send at least `Strict-Transport-Security` (usually from the reverse proxy), and `Content-Security-Policy: frame-ancestors 'none'` on the sign-in and account pages, so another site can't frame them (clickjacking). A full Content Security Policy depends on your templates and scripts.

## Roles and Permissions

With a `role_service`, the role checks ask NeoZen for the signed-in subject's roles, whatever your user model holds:

```python
from neozen.storage.sqlalchemy import RoleServiceFactory

neozen = NeoZen(
    app,
    session_service=session_service,
    role_service=RoleServiceFactory(session_factory),
)


@app.route("/admin")
@roles_required("admin")
def admin_dashboard():
    return render_template("admin/dashboard.html")


@app.route("/articles/<id>", methods=["DELETE"])
@permissions_required("article:delete")
def delete_article(id): ...
```

`roles_required` wants one of the roles, `permissions_required` all of the permissions, granted by the subject's global roles. A visitor who isn't signed in is sent to sign in. A signed-in one without them gets your app's 403. In your code, `has_role("admin")` and `has_permission("article:delete")` answer the same questions; if you keep your own user table, your `User.has_role` can delegate to them. The roles are loaded once per request, however many checks the page makes.

Without a `role_service`, the decorators read the user object's `roles` (role names) and `permissions` attribute instead, or its `has_permission` method.

## Demo Application

A complete Flask demo is available at `demos/flask/` in the repository, including:

- Registration with first-user-gets-admin logic
- Login with password, magic link, TOTP 2FA
- Social login (Google, GitHub)
- WebAuthn/Passkeys
- Admin console (user, role, session management)
