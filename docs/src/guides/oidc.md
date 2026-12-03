# OpenID Connect Provider

NeoZen includes an OpenID Connect 1.0 Provider built on top of the OAuth 2.1 server. It provides discovery, JWKS, ID token signing, UserInfo, consent management, RP-initiated logout, and dynamic client registration.

## Installation

```bash
uv add "neozen[oidc]"
```

This installs `pyjwt[crypto]` for JWT signing.

## Quick Start

```python
from neozen.core.oidc import (
    InMemoryKeyManager,
    IDTokenGenerator,
    DefaultClaimsProvider,
)
from neozen.core.oidc.discovery import build_metadata_from_base_url
from neozen.web.oidc import (
    DiscoveryEndpoint,
    JWKSEndpoint,
    UserInfoEndpoint,
)

# Set up key management (rotates RSA signing keys)
key_manager = InMemoryKeyManager()  # use a persistent backend in prod

# ID token generator
id_token_gen = IDTokenGenerator(
    key_manager=key_manager,
    issuer="https://auth.example.com",
)

# Claims provider (reads attributes from your subject model)
claims_provider = DefaultClaimsProvider(my_subject_lookup)

# Discovery metadata
metadata = build_metadata_from_base_url(
    issuer="https://auth.example.com",
    base_url="https://auth.example.com",
)

# HTTP endpoints
discovery = DiscoveryEndpoint(metadata)
jwks = JWKSEndpoint(key_manager)
userinfo = UserInfoEndpoint(
    token_service=oauth_token_service,
    claims_provider=claims_provider,
)
```

Each adapter can mount discovery and JWKS for you: `create_oidc_router` (Litestar), `create_oidc_routes` (Starlette) and `create_oidc_blueprint` (Flask), from `neozen.ext.<framework>.oauth`. With a config file, `NeoZenFactory` builds the ID token generator and the discovery metadata from `[oauth_server]` (see the [configuration reference](../reference/configuration.md#oauth-server)), so the issuer and signing keys are the same everywhere.

## Endpoints

!!! note "Not mounted for you"
    The adapters' OIDC routers mount discovery and JWKS only: mount `UserInfoEndpoint` (and the end-session and registration endpoints) in your app, at the paths discovery advertises. `neozen serve` mounts discovery, JWKS and UserInfo when `[oauth_server]` is enabled ([self-hosted quickstart](../get-started/self-hosted.md#sign-apps-in-through-neozen)).

| Endpoint | Path | Returns |
|----------|------|---------|
| Discovery | `/.well-known/openid-configuration` | Provider metadata |
| JWKS | `/.well-known/jwks.json` | Public signing keys |
| UserInfo | `/userinfo` | Subject claims (Bearer auth) |
| End Session | `/oauth/end_session` | Logout flow |
| Registration | `/oauth/register` | Dynamic client registration |

## Silent Authentication

With `prompt=none`, the authorization endpoint never shows a page: it sends the client `login_required` when the user isn't signed in, and `consent_required` when the grant doesn't cover the request (OIDC Core §3.1.2.1).

## Signing In Again

With `prompt=login`, or with `max_age` and a sign-in older than that many seconds, the user is sent to sign in again, even if they are signed in. They come back with the request's parameters and a `login_after` mark, signed over the request: a sign-in after the mark satisfies the request, so they aren't sent to sign in a second time, and the mark doesn't work for any other request. The ID token's `auth_time` says when they signed in.

That needs to know when the user signed in. The adapters read it from NeoZen's session (`login_user` starts a new one at each sign-in), so an app that signs users in with NeoZen has nothing to do. An app that signs users in itself passes `auth_time` to `handle_authorization_request` and `handle_consent` if it mounts the endpoint itself; otherwise `prompt=login` and `max_age` get `login_required`, and its ID tokens carry no `auth_time`.

A POSTed authorization request (OIDC Core §3.1.2.1) is answered as a GET one: a POST to the authorization endpoint is a consent form only if it carries a `consent_token`.

## Consent Form

When a user hasn't yet granted a client access, the authorization endpoint answers with `requires_consent` and a `consent_data` object, and your app renders the consent page. The form posts back to the authorization endpoint with every field of `consent_data` as a hidden input, plus the user's answer:

```html
<form method="post" action="/oauth/authorize">
  {% for name in ["client_id", "redirect_uri", "scope", "state",
                  "code_challenge", "code_challenge_method", "nonce",
                  "consent_token"] %}
    <input type="hidden" name="{{ name }}" value="{{ consent_data[name] or '' }}">
  {% endfor %}
  <button name="approved" value="true">Allow</button>
  <button name="approved" value="false">Deny</button>
</form>
```

`consent_token` is what makes the form safe against cross-site request forgery: it is signed, expires after ten minutes, and is bound to the signed-in user and to the exact request. A submission without a valid one is refused, whatever framework serves the page. Your other forms (login, logout, settings) need your framework's CSRF protection: see the [Flask](flask.md#csrf-protection) and [Litestar](litestar.md#csrf-protection) guides; with Starlette, use a middleware such as [starlette-csrf](https://github.com/frankie567/starlette-csrf). Empty values are fine: an empty field counts as absent.

## Key Management

The `KeyManager` protocol manages RSA signing keys for ID tokens:

```python
manager = InMemoryKeyManager()

# Get current signing key
key = await manager.get_active_signing_key()

# Rotate (old key kept for verification of in-flight tokens)
new_key = await manager.rotate_key()

# Get all public keys (for JWKS)
jwks = await manager.get_jwks()
```

`InMemoryKeyManager` forgets the keys on restart, which signs users out of every relying party. In production use `FileKeyManager`, which keeps the key in a PEM file:

```python
from datetime import timedelta
from neozen.core.oidc import FileKeyManager

manager = FileKeyManager("/etc/myapp/oidc-signing-key.pem", retention=timedelta(days=1))
```

The file is created with mode 0600 if absent. An existing file readable by group or others is refused with `KeyFileError`, as is one that is not an RSA private key; pass `group_readable=True` for a host that keeps its secrets `root:<service group> 0640`. The `kid` is the key's RFC 7638 thumbprint, so it is stable across restarts. `rotate_key()` moves the old key to `<path>.previous`, and the one there to `<path>.previous.<time>`: each stays in the JWKS for `retention` after its rotation (set it above your ID and access token lifetimes), however many rotations follow, and a rotation deletes those older. Rotations take turns, on a lock on `<path>.lock` (not on Windows: rotate from one process there). Back up the files.

For a database or KMS, implement the `KeyManager` protocol.

## ID Tokens

ID tokens are returned automatically from the OAuth token endpoint when the request includes the `openid` scope:

```python
from neozen.web.oauth import TokenEndpoint

endpoint = TokenEndpoint(
    oauth_token_service,
    oauth_client_service,  # authenticates the client on every request
    id_token_generator=id_token_gen,
    claims_provider=claims_provider,
)
# Now POST /token with scope=openid email returns id_token in the response
```

## Scopes and Claims

Standard OIDC scope-to-claims mapping is built in:

| Scope | Claims |
|-------|--------|
| `openid` | `sub` |
| `profile` | name, family_name, given_name, preferred_username, picture, locale, ... |
| `email` | email, email_verified |
| `phone` | phone_number, phone_number_verified |
| `address` | address |

NeoZen's subjects have no phone number or address, so the discovery document lists `openid`, `profile` and `email` only. If your subjects have `phone_number` or `address`, `DefaultClaimsProvider` returns them: add the scopes to `OIDCProviderMetadata(scopes_supported=...)`.

The ID token and UserInfo contain the standard claims the granted scopes allow. For custom claims (a role, `groups`), return them in `SubjectClaims.extra` from your `ClaimsProvider`; they are not filtered by scope, since the provider receives the scopes and decides.

## Embedding in a Host Application

An application with its own user table, sign-in and HTTP handlers can use the provider services without NeoZen's subject table, session middleware or routes:

- **Tables.** Import only `neozen.storage.sqlalchemy.oauth_models`: the five OAuth tables live on NeoZen's own `MetaData` (`neozen.storage.sqlalchemy.base.Base.metadata`), never in yours. Create them in your own migrations, and follow NeoZen's when a release changes them (0.10 adds a nullable `used_at` to `oauth_authorization_codes`). Their `subject_id` is a plain string, with no foreign key. A repository of your own for the authorization codes needs `claim(obj, field, value)` (`ClaimingRepositoryProtocol`), which sets the field only if it is still empty in the database and says whether it did.
- **Subjects.** `AuthorizationEndpoint.handle_authorization_request(params, subject)` and `handle_consent(form, subject)` accept the signed-in subject's id as a string, or `None` for an anonymous request (`requires_login` is then set and `consent_data` holds the request to resume after your sign-in page).
- **Tokens.** `TokenEndpoint(token_service, client_service, id_token_generator=..., claims_provider=...)` authenticates the client (HTTP Basic, or `client_secret` in the form) on every grant. Use the same key for the authorization endpoint's `code_hash_key` and the token service's `token_hash_key`.
- **Transactions.** Commit when `TokenEndpoint` raises `TokenError`, not only on success: a used refresh token or a used authorization code coming back revokes the client's tokens for that subject (RFC 6749 §4.1.2), and rolling back would keep them valid. Exchanged codes are marked used, not deleted.
- **Disabled accounts.** `OAuthTokenService` requires `subject_status=`: any object with `async is_active(subject_id, *, client_id) -> bool` (`neozen.storage.sqlalchemy.ActiveSubjects` for NeoZen's subject table), so a disabled account, or one the host no longer lets into that client, can no longer redeem a code or refresh a token, and its tokens introspect as inactive. Pass `None` only if nothing can disable a subject.
- **Resets, recoveries and departures.** Give `PasswordResetService` and `AccountRecoveryService` `oauth_tokens=OAuthTokenRevokerFactory(session_factory)` (required: `None` is for hosts that aren't providers), and a reset or a recovery revokes the subject's access and refresh tokens, in every client: whoever held the account may hold a client's refresh token. Deactivating a subject in the admin console or over SCIM revokes them too, so that reactivating it brings none back. `end_oauth_tokens(session, subject_id)` does the same in your own code. A JWT access token (`access_token_signer`) is checked by resource servers without its row: it lasts until it expires, an hour by default.
- **Claims per client.** `get_claims(subject_id, scopes, *, client_id)` receives the client the claims are for, so a host can give each app a different view of a subject (the role it has there); returning `None` refuses the subject to that client at userinfo.
- **PKCE.** Required by default. A confidential client whose relying party sends no code challenge can be exempted with `create_client(..., require_pkce=False)` (or `update_client`), or all confidential clients at once with `AuthorizationEndpoint(..., require_pkce=False)`. An exempt client still authenticates with the client secret at the token endpoint. A code issued with a challenge always needs the matching verifier. A public client cannot be exempted.
- **Back-channel logout.** A client that ends its sessions on request registers `backchannel_logout_uri` (`create_client` or `update_client`; an empty string removes it). `LogoutTokenGenerator(key_manager, issuer).generate(subject_id, client_id)` signs the logout token to POST there as `logout_token` (OIDC Back-Channel Logout 1.0): it names the subject, no session, so the client ends all of that subject's sessions. Deciding when to send it, and delivering it, are the host application's; set `backchannel_logout_supported` in the discovery metadata when it does.
- **Introspection.** A confidential client introspects its own tokens; another client's read as inactive. List the resource servers that check any client's tokens in `introspectors` (`oauth_endpoints`, or the adapters' OAuth router functions).
- **Clients.** `OAuthClientService.create_client(...)` returns the plaintext secret once; `delete_client(client_id)` removes the client with its grants, codes and tokens.
- **Keys.** `FileKeyManager(path)`, see [Key Management](#key-management).

With Litestar, `create_oauth_router(..., login_redirect=..., transaction=...)` serves the same services without session middleware. See [the configuration reference](../reference/configuration.md) for `transaction`.

## Consent Management

The authorization endpoint records what a user consents to as a grant (`OAuthGrantModel`): one per user and client, with the scopes granted. A user's trusted apps are their grants:

```python
grants = await grant_repository.get_many_by(subject_id=user_id)
```

To withdraw consent, `revoke_grant` deletes the grant with the client's codes and tokens for that user; the client's next authorization request asks for consent again:

```python
await client_service.revoke_grant(client_id, user_id)
```

Like `delete_client`, it needs the grant, code and token repositories passed to `OAuthClientService`.

## RP-Initiated Logout

```python
from neozen.web.oidc import EndSessionEndpoint

endpoint = EndSessionEndpoint(
    client_service, id_token_verifier=IDTokenVerifier(key_manager, issuer)
)
result = await endpoint(query_params, subject_id=signed_in_subject_id)

if result.require_confirmation:
    ...  # ask the user, then log out
elif result.post_logout_redirect_uri:
    # Destroy session, then redirect
    ...
```

`require_confirmation` is set unless the request has an `id_token_hint` that the verifier accepts (an expired one is fine) and that was issued to the signed-in subject, passed as `subject_id`: otherwise any site could log users out with a link, a hint from its own account included. A `client_id` that isn't the hint's audience is refused.

## Dynamic Client Registration

```python
from neozen.web.oidc import RegistrationEndpoint

endpoint = RegistrationEndpoint(client_service)
response = await endpoint({
    "redirect_uris": ["https://app.example.com/callback"],
    "client_name": "My App",
})
# Returns client_id, client_secret, etc.
```

`registration_reply(endpoint, body)` gives the HTTP answer: 201 with the credentials and `Cache-Control: no-store`, or 400 with the RFC 7591 error.

Registration accepts only the `code` response type and the `client_secret_basic` and `client_secret_post` authentication methods (`none` for native clients). It accepts https redirect URIs, and http ones only on a loopback host (`localhost`, `127.0.0.1`, `::1`). A native client (`"application_type": "native"`) can also use a private-use scheme in reverse-domain form, such as `com.example.app:/callback`. A client can register only for the scopes in `allowed_scopes` (by default `openid profile email`), and gets all of them when it asks for none. Likewise for grants: `allowed_grant_types` defaults to `authorization_code` and `refresh_token`. Allowing `client_credentials` hands tokens of their own to whoever registers.

The endpoint is not authenticated: restrict access to it, for instance with an initial access token, before exposing it.

## CORS

```python
from neozen.web.oidc.cors import collect_allowed_origins

origins = await collect_allowed_origins(client_service)
# Use as CORS middleware allowed_origins
```

Every active client's redirect URIs become allowed origins, including those of dynamically registered clients. Don't allow credentials (cookies) in that CORS configuration: the token, UserInfo and JWKS endpoints don't need them.
