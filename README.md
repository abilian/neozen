# NeoZen

**Authentication and authorization for modern Python applications.**

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](https://git.sr.ht/~sfermigier/neozen/tree/main/item/LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)

NeoZen (**N**eoZe**N** = Auth**N** + Auth**Z**) is a framework-agnostic authentication and authorization toolkit for Python. It can also run, secondarily, as a self-hosted service with an admin console; that service is also a small identity provider (OpenID Connect, and SCIM; experimental).

> **Status**: NeoZen is 0.x. Docs, tests, packaging and the reference deployment are in good shape, but the API isn't stable before 1.0: [CHANGES.md](https://git.sr.ht/~sfermigier/neozen/tree/main/item/CHANGES.md) says what each release changes, and what to do. Some features are experimental or sketched: see [Status](https://neozen.lab.abilian.com/status/).

## Two ways to use NeoZen

### As a library

`pip install neozen` and embed it in your own Litestar, Starlette, Flask, or other Python web app. Bring your own User model. Pick the factors you need.

```bash
pip install "neozen[sqlalchemy,password]"
```

See the [Developer Quickstart](https://neozen.lab.abilian.com/get-started/quickstart/): a runnable 80-line Litestar app in under five minutes.

### As a self-hosted service

`docker compose up -d` to run NeoZen as its own IAM service with an admin console. Other apps can sign in through it with OpenID Connect, and a directory can provision its users and groups over SCIM (experimental: password sign-in, consent and sign-out pages).

```bash
cd deploy/docker
docker compose up -d
docker compose logs neozen | grep NEOZEN-BOOTSTRAP-CREDENTIALS -A 6
```

See the [Self-Hosted Quickstart](https://neozen.lab.abilian.com/get-started/self-hosted/): a working self-hosted IAM in under ten minutes.

## What NeoZen provides

- **Authentication**: passwords (Argon2id), magic links, TOTP, email OTP, WebAuthn/passkeys, social login (Google, GitHub), sign-in through an OpenID Connect provider (experimental)
- **Authorization**: role-based access control (RBAC), permissions, policy-based authorization
- **OAuth 2.1 server**: authorization code with PKCE, refresh, client credentials
- **OpenID Connect 1.0 Provider** (experimental): discovery, JWKS, ID tokens, UserInfo, consent, RP-initiated logout, dynamic client registration, `prompt=login` and `max_age`
- **SCIM 2.0 server** (experimental): User and Group resources with filters and PATCH, as framework-neutral handlers your app mounts, and SQL adapters for both
- **LDAP backend** (experimental): read-only LDAP/Active Directory with bind-based password authentication; no writes, pooling or group lookups
- **Organizations**: members, owners, roles in them and on your resources, invitations
- **Groups**: kept by administrators, by a directory over SCIM, or by rules of your own
- **Sessions, rate limiting, i18n**
- **Account lockout**: a `LockoutManager` your login handler calls; the factors don't call it
- **Framework adapters** for Flask, Litestar, Starlette
- **Storage**: SQLAlchemy; Peewee, Tortoise ORM and plain SQL for the generic repository only
- **Admin console** (Litestar) with user management, bulk import/export, and a live audit log of the console's own actions
- **Reference deployment**: Dockerfile, docker-compose, starter Helm chart, `neozen serve` production-mode CLI

## Design principles

- **Framework-agnostic**: works with Flask, Litestar, Starlette, or any WSGI/ASGI app
- **Protocol-based**: depend on interfaces, not implementations
- **Bring Your Own Model**: factory functions and split protocols let you plug your own User model without inheriting from NeoZen base classes
- **Secure by default**: Argon2id hashing, timing-safe comparison, hashed session tokens, PKCE, refresh-token rotation
- **Modular**: use only the components you need
- **Type-checked** across mypy, ty, pyrefly, and zuban

## Documentation

Full docs at <https://neozen.lab.abilian.com/> (or build locally with `make -C docs serve`).

- [Developer Quickstart (5 min)](https://neozen.lab.abilian.com/get-started/quickstart/)
- [Self-Hosted Quickstart (10 min)](https://neozen.lab.abilian.com/get-started/self-hosted/)
- [Cheat Sheet](https://neozen.lab.abilian.com/guides/cheat-sheet/)
- [Bring Your Own Model](https://neozen.lab.abilian.com/guides/bring-your-own-model/)
- [Status](https://neozen.lab.abilian.com/status/): what is stable, experimental or a sketch

## Development

```bash
# Clone
git clone https://git.sr.ht/~sfermigier/neozen
cd neozen

# Install with all extras
uv sync --all-extras

# Run the full test suite
uv run pytest tests/a_unit tests/b_integration tests/c_e2e

# Lint
uv run ruff check

# Build the docs
make -C docs serve

# Rebuild the admin console's scripts and styles (needs Node)
make assets
```

The admin console's scripts and styles are bundled with Vite from `frontend/` into `src/neozen/admin/static/`, which is committed, so installing NeoZen needs no Node. Rebuild them after changing a template's Tailwind classes or a script, and commit the result.

## License

Apache License 2.0. See [`LICENSE`](https://git.sr.ht/~sfermigier/neozen/tree/main/item/LICENSE).

NeoZen is sponsored by [Abilian SAS](https://abilian.com). Abilian's interest in NeoZen is in consulting and integration services around the OSS, not in a product upsell. There is no paid tier and no open-core gating.
