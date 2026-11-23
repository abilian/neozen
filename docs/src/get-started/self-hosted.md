# Self-Hosted Quickstart

**Audience**: a small team that wants to run NeoZen as a standalone IAM service that other apps talk to over OIDC, with an admin console for day-to-day user management.

**Goal**: a working self-hosted IAM in under 10 minutes.

If instead you want to embed NeoZen as a library inside your own Python app, see the [Developer Quickstart](quickstart.md).

!!! note "What it serves"

    The **admin console** plus `/healthz` and `/readyz` health endpoints, and, with `[oauth_server] enabled = true`, an OpenID Connect provider other apps sign their users in through ([below](#sign-apps-in-through-neozen)). The provider is experimental: password sign-in, consent and sign-out pages, no second factor. An identity provider can provision users over SCIM ([how](../guides/scim.md#in-neozen-serve)). See [Status](../status.md).

---

## 1. Prerequisites

- Docker (Docker Desktop, Colima, Podman, etc.)
- 5 minutes

You don't need to install Python, set up a database or create the schema.

## 2. Boot the stack

Run this from a clone of the NeoZen repository:

```bash
cd deploy/docker
docker compose up -d
```

This brings up two containers:

- **`postgres`**: PostgreSQL 16 with a persistent named volume
- **`neozen`**: the NeoZen `serve` app on port `8000`

Wait for the healthchecks to pass (usually ~10 seconds):

```bash
docker compose ps
# STATUS should show (healthy) for both services
```

## 3. Find the bootstrap admin password

NeoZen prints a one-time admin password on first start. Grep for it:

```bash
docker compose logs neozen | grep NEOZEN-BOOTSTRAP-CREDENTIALS -A 7
```

You'll see something like:

```
======================================================================
  NEOZEN-BOOTSTRAP-CREDENTIALS
======================================================================
  email:    admin@localhost
  password: gK7xQ2pN9LmBvYwFh4tRcWzA

  This password is shown ONCE. Copy it now and change it
  on first login (account menu > Change password, or
  /account/password). It is not logged or stored in plain text.
======================================================================
```

**Copy this password now**. It's not stored anywhere else. The banner only fires the first time the database is empty.

## 4. Open the admin console

Browse to <http://localhost:8000/login> and sign in with `admin@localhost` and the password you just copied.

Every console page requires this sign-in. The console accepts any active
account with a password that holds the `superuser` or `admin` role globally;
grant one with `neozen role assign -s <subject-id> -r admin`.

Change the bootstrap password right away: open the account menu (top right) and choose **Change password**, or browse to <http://localhost:8000/account/password>. Changing it signs out your other console sessions.

You should land on the dashboard. From here you can:

- Create users
- Bulk-import users from CSV
- Manage roles and permissions
- View the audit log of console actions (with live updates)

The settings and security policies pages are read-only. They show what the console itself runs with: database, admin role, cookies, session lifetime, the password rules for admin password changes and the sign-in throttling. Change these with `AdminConfig` or the environment variables below, not in the console. The settings subpages also list the registered OAuth clients, the database's response time and schema revision, and, from the `neozen.toml` the console finds (`NEOZEN_CONFIG`, the working directory, the project root), the applications' social login, OAuth server and email settings, without their secrets. Policies your application sets in code don't appear there.

The bootstrap admin has the `superuser` role, which makes it a **superadmin**. A subject with the `admin` role is a plain **admin**: it manages users, sessions and groups, but only a superadmin can define roles and permissions, grant or remove `superuser`, act on a superadmin's account, or import a CSV that updates existing users. Every change made in the console is recorded in the audit log, with the admin who made it.

Sign-in to the console is limited to five failed attempts per address and email every 15 minutes.

## 5. Stop and restart

```bash
docker compose stop      # stops the containers, keeps the data
docker compose start     # starts them again
docker compose down      # stops and removes the containers (data persists in the volume)
docker compose down -v   # ALSO removes the database volume — clean slate
```

The PostgreSQL data lives in a Docker named volume, so `stop` / `start` is safe. Only `down -v` wipes the data.

---

## Sign apps in through NeoZen

With an `[oauth_server]` section in `neozen.toml`, `neozen serve` is an OpenID Connect provider too:

```toml
[oauth_server]
enabled = true
issuer = "https://auth.example.com"         # the URL it is served at
signing_key_file = "data/oidc-signing.pem"  # created on first start
```

Register each app as a client, and give it the client id and secret:

```bash
neozen client create --name "My App" --confidential \
  --redirect-uri https://app.example.com/callback \
  --scope openid --scope email --scope profile
```

A client may ask only for the scopes it was given.

The app then finds everything from `https://auth.example.com/.well-known/openid-configuration`. Its users sign in at `/signin` with their NeoZen email and password, approve the app once, and come back with an authorization code (PKCE required). That sign-in doesn't open the admin console: the console still wants an admin. They sign out at `/signout`, or from the app through RP-initiated logout (`end_session_endpoint` in the discovery document): with the ID token as `id_token_hint`, NeoZen signs them out and sends them to the `post_logout_redirect_uri`, which must be one of the app's redirect URIs; without one, it asks them first. An app registered with a back-channel logout URI (`neozen client create ... --backchannel-logout-uri https://app.example.com/backchannel-logout`) is sent a logout token when its user signs out of NeoZen, from any app, so it can end that user's sessions too.

---

## Production hardening

The reference compose file is designed for "small team self-hosted" deployments: a single replica, embedded Postgres, and no TLS termination. For production:

### TLS

Terminate TLS at an external reverse proxy (nginx, traefik, ingress controller). NeoZen does not handle TLS itself.

Set `FORWARDED_ALLOW_IPS` to the proxy's address (uvicorn reads it from the environment). NeoZen keys rate limits and account lockout on the client address, and only trusts `X-Forwarded-For` from those IPs; without it, every client shares the proxy's address.

Have the proxy send `Strict-Transport-Security: max-age=31536000; includeSubDomains` too, so browsers never reach the console over plain HTTP. NeoZen sets the other security headers itself: a `Content-Security-Policy` that runs only the console's own scripts, served with it from `/static` (no CDN), and refuses framing, with `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin`.

### Real secret key

Generate a real secret key; `docker compose` and the server refuse to start without one:

```bash
openssl rand -hex 32 > .env.secret
# Then in deploy/docker/.env:
echo "NEOZEN_SECRET_KEY=$(cat .env.secret)" >> .env
echo "POSTGRES_PASSWORD=$(openssl rand -hex 32)" >> .env
```

The compose file reads `.env` automatically.

### External Postgres

In production, point at a managed Postgres instance and remove the `postgres` service from compose:

```yaml
services:
  neozen:
    environment:
      NEOZEN_DATABASE_URL: postgresql+asyncpg://user:pass@db.example.com:5432/neozen
```

### Secrets via files

For Docker secrets / Kubernetes secret mounts, use the `_FILE` variant of any environment variable:

```yaml
environment:
  NEOZEN_SECRET_KEY_FILE: /run/secrets/neozen_secret_key
  NEOZEN_DATABASE_URL_FILE: /run/secrets/neozen_db_url
```

### Backups

Back up the Postgres volume on a schedule. NeoZen has no opinion on how: `pg_dump`, Postgres replication and snapshots all work.

### Monitoring

The serve app exposes two health endpoints:

- `GET /healthz`: liveness. Returns 200 if the process is up.
- `GET /readyz`: readiness. Returns 200 if the database is reachable.

Wire both into your orchestrator. Restart on `/healthz` failure; remove from service rotation on `/readyz` failure.

---

## Kubernetes (Helm)

A starter Helm chart ships in `deploy/helm/`:

```bash
helm install neozen ./deploy/helm \
  --set secrets.secretKey="$(openssl rand -hex 32)" \
  --set secrets.databaseUrl="postgresql+asyncpg://neozen:password@my-postgres:5432/neozen"

kubectl logs deployment/neozen | grep NEOZEN-BOOTSTRAP-CREDENTIALS -A 7
```

The chart is minimal: a single replica and an externally managed PostgreSQL, without autoscaling or network policies. See `deploy/helm/README.md` for the full configuration reference and for what the chart leaves out.

For production, create a Secret out-of-band and reference it via `secrets.existingSecret`:

```bash
kubectl create secret generic neozen-secrets \
  --from-literal=NEOZEN_SECRET_KEY="$(openssl rand -hex 32)" \
  --from-literal=NEOZEN_DATABASE_URL="postgresql+asyncpg://..."

helm install neozen ./deploy/helm \
  --set secrets.existingSecret=neozen-secrets \
  --set ingress.enabled=true \
  --set ingress.hosts[0].host=neozen.example.com \
  --set ingress.hosts[0].paths[0].path=/ \
  --set ingress.hosts[0].paths[0].pathType=Prefix
```

---

## Migrations

On first start, NeoZen creates the schema and records its revision in its own Alembic version table, `neozen_alembic_version`. On later starts, it checks that revision: if the database was left at an older one, `neozen serve` refuses to start and says so. Run the migrations, which ship in the package, then start it again:

```bash
# Inside the container
docker compose exec neozen neozen db upgrade

# Or anywhere NeoZen is installed (with NEOZEN_DATABASE_URL set)
NEOZEN_DATABASE_URL="postgresql+asyncpg://..." neozen db upgrade
```

A database migrated by NeoZen 0.9 has its revision in `alembic_version`. The first upgrade moves it to `neozen_alembic_version` and drops the old table.

The migrations automatically translate async-driver URLs (`postgresql+asyncpg://`, `sqlite+aiosqlite://`) to their sync equivalents, so the same `NEOZEN_DATABASE_URL` works for both the running application and the migration tooling.

### Expired rows

Sessions, OAuth codes and tokens, sign-in links, email codes and reset links stay in the database after they expire. Delete them on a schedule, daily for instance:

```bash
docker compose exec neozen neozen db purge                  # expired over 7 days ago
docker compose exec neozen neozen db purge --older-than 1d
```

A refresh token without an expiry stays, and so do expired role assignments and invitations, which the admin console shows. The sign-in rate limiter cleans up its own rows.

---

## Configuration reference

| Environment variable | Default | Notes |
|---|---|---|
| `NEOZEN_DATABASE_URL` | `sqlite+aiosqlite:///data/neozen.db` | Async SQLAlchemy URL. The `_FILE` variant reads from a file. |
| `NEOZEN_SECRET_KEY` | none | **Required**, at least 32 characters (`openssl rand -hex 32` gives 64): the server refuses to start without it or with a shorter one, such as the old `change-me-in-production` placeholder. In `neozen serve` it signs the console's CSRF tokens. The `_FILE` variant reads from a file, and a path it can't read stops the server. |
| `NEOZEN_BIND_HOST` | `0.0.0.0` | Bind interface for the HTTP server. |
| `NEOZEN_BIND_PORT` | `8000` | Bind port. |
| `NEOZEN_WORKERS` | `1` | Uvicorn worker processes. They share admin sign-ins through `NEOZEN_SESSION_DIR`; running several hosts is deferred to a future enterprise-focused release. |
| `NEOZEN_SESSION_DIR` | `data/sessions` | Where admin console sessions are kept, shared by the workers. Put it on a volume to keep sign-ins across container restarts. |
| `NEOZEN_LOG_LEVEL` | `INFO` | Standard Python log levels. |
| `NEOZEN_BOOTSTRAP_ADMIN` | `true` | If true and the database is empty, create a bootstrap admin and print the credentials once. |
| `NEOZEN_BOOTSTRAP_ADMIN_EMAIL` | `admin@localhost` | Email for the bootstrap admin. |
| `NEOZEN_COOKIE_SECURE` | `true` | Secure flag on the admin session cookie. Set `false` only when serving over plain HTTP from a host other than `localhost` (browsers accept Secure cookies on `http://localhost`, except Safari). |

CLI flags override environment variables:

```bash
neozen serve --host 127.0.0.1 --port 9000 --workers 4 --log-level debug --no-bootstrap
```

---

## Where to go next

- [Configuration reference](../reference/configuration.md): full config schema (TOML + env vars)
- [Authorization (RBAC)](../guides/authorization.md): roles and permissions
- [SCIM 2.0](../guides/scim.md): provisioning users and groups from an upstream IdP (library only; `neozen serve` doesn't mount it)
- [LDAP backend](../guides/ldap.md): authenticate against a corporate LDAP/Active Directory directory
