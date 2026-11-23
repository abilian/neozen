# OAuth Client Reference

**Module**: `neozen.core.oauth_client`

The OAuth client handles social login flows with external providers (Google, GitHub, etc.).

## OAuthClientService

```python
import httpx

from neozen.core.oauth_client.service import OAuthClientService
from neozen.core.oauth_client.providers.google import (
    GoogleProvider,
    create_google_config,
)
from neozen.core.oauth_client.providers.github import (
    GitHubProvider,
    create_github_config,
)

http = httpx.AsyncClient()
service = OAuthClientService(
    social_account_repository=social_account_repo,
    state_repository=state_repo,
    http_client=http,
)

# Register providers
google_config = create_google_config(google_id, google_secret)
github_config = create_github_config(github_id, github_secret)
service.register_provider_instance(
    GoogleProvider(config=google_config, http_client=http)
)
service.register_provider_instance(
    GitHubProvider(config=github_config, http_client=http)
)
```

`register_provider_instance` keeps the provider's own behaviour: `GitHubProvider` looks up the primary email when the profile hides it. `register_provider(config)` builds a generic `OAuthProvider` from a configuration, for a provider NeoZen has no class for.

### Methods

| Method | Description |
|--------|-------------|
| `begin_authorization(provider_id, redirect_uri, *, existing_subject_id=None)` | Start OAuth flow, returns URL + state |
| `handle_callback(provider_id, code, state, *, browser_state)` | Check the state belongs to this browser, exchange code for tokens + user info |
| `get_or_create_subject_id(callback_result)` | The subject this provider identity is linked to, as `(subject_id, False)`, or `(None, True)`. It creates nothing |
| `link_account(subject_id, callback_result)` | Link the provider identity to a subject |
| `update_tokens(subject_id, provider_id, callback_result)` | Update stored tokens |
| `refresh_access_token(provider_id, refresh_token)` | Refresh an expired access token |
| `unlink_account(subject_id, provider_id)` | Remove social account link |
| `get_linked_accounts(subject_id)` | List linked social accounts |

## Authorization Flow

### 1. Begin Authorization

```python
result = await service.begin_authorization(
    "google", redirect_uri="https://app.com/callback"
)
# result.authorization_url -- redirect the user here
# result.state             -- keep it in this browser's session
session["oauth_state"] = result.state
```

### 2. Handle Callback

```python
callback = await service.handle_callback(
    provider_id="google",
    code=request.query_params["code"],
    state=request.query_params["state"],
    browser_state=session.pop("oauth_state", None),
)
# callback.user_info  -- OAuthUserInfo (email, name, avatar, etc.)
# callback.tokens     -- OAuthTokens (access_token, refresh_token, etc.)
```

### 3. Link or Create Account

```python
subject_id, is_new = await service.get_or_create_subject_id(callback)

if is_new:
    # Your code: create a user, or refuse (see below)
    subject_id = await create_user(callback.user_info)
    await service.link_account(subject_id, callback)
else:
    # Update tokens for existing user
    await service.update_tokens(subject_id, "google", callback)
```

Once linked, a person is found by `provider_id` and `provider_user_id`, never by email, which may change at the provider.

### Whose Email Is It?

On the first sign-in, an account may already have the email the provider gives. That doesn't make them the same person:

- **`email_verified` is what the provider says.** One that lets people choose their address would open anyone's account.
- **The account may not be its holder's.** Someone can register another person's address, and wait for them to sign in through the provider. An account whose own email was never verified shouldn't be opened this way.

So open an existing account by email only if you trust the provider for that address, by domain, and both sides are verified:

```python
def may_open(user_info, account, trusted_domains: set[str]) -> bool:
    _, _, domain = (user_info.email or "").rpartition("@")
    return (
        user_info.email_verified
        and account.is_verified
        and domain.lower() in trusted_domains
    )
```

Otherwise, refuse the sign-in and say why. The holder signs in as they usually do, then links the provider:

```python
result = await service.begin_authorization(
    "google",
    redirect_uri="https://app.com/callback",
    existing_subject_id=current_user.id,
)

# In the callback, before the code of step 3:
if callback.existing_subject_id is not None:
    _, is_new = await service.get_or_create_subject_id(callback)
    linked = await service.get_linked_accounts(callback.existing_subject_id)
    if not is_new or any(account.provider_id == "google" for account in linked):
        ...  # linked already, or the account has another Google identity: refuse
    else:
        await service.link_account(callback.existing_subject_id, callback)
```

An account has at most one identity per provider: `update_tokens` and `unlink_account` look it up by provider, and fail if there are two.

## Token Refresh

When an access token expires:

```python
new_tokens = await service.refresh_access_token("google", old_refresh_token)
# new_tokens.access_token   -- fresh access token
# new_tokens.refresh_token  -- new or original refresh token
# new_tokens.expires_in     -- seconds until expiration
```

## Provider Configuration

```python
from neozen.core.oauth_client.models import OAuthProviderConfig

config = OAuthProviderConfig(
    provider_id="google",
    display_name="Google",
    authorization_endpoint="https://accounts.google.com/o/oauth2/v2/auth",
    token_endpoint="https://oauth2.googleapis.com/token",
    userinfo_endpoint="https://www.googleapis.com/oauth2/v3/userinfo",
    client_id="your-client-id",
    client_secret="your-client-secret",
    scopes=["openid", "email", "profile"],
    use_pkce=True,
)
```

## Built-in Providers

| Provider | Module | Scopes |
|----------|--------|--------|
| Google | `neozen.core.oauth_client.providers.google` | openid, email, profile |
| GitHub | `neozen.core.oauth_client.providers.github` | user:email, read:user |
| Any OpenID Connect provider | `neozen.core.oauth_client.providers.oidc` (`OIDCProvider.discover`) | openid, email, profile |

## OpenID Connect providers

`OIDCProvider` signs in through any OpenID Connect provider (Keycloak, Entra ID, Okta, ProConnect, `neozen serve`…), from its discovery document:

```python
import httpx
from neozen.core.oauth_client import OIDCProvider

provider = await OIDCProvider.discover(
    "https://idp.example.com/realms/main",  # the issuer, exactly as the provider names it
    client_id="your-client-id",
    client_secret="your-client-secret",
    http_client=httpx.AsyncClient(),
    provider_id="keycloak",
    scopes=["email", "profile"],  # openid is always asked for
)
service.register_provider_instance(provider)
```

The flow is the one above. On the callback, `handle_callback` verifies the ID token: its signature against the provider's keys (RS256, ES256 or PS256; fetched again once when a token names an unknown key, as when the provider rotates them), its issuer, audience, expiry, and the nonce sent with this sign-in. If the provider has a UserInfo endpoint, its answer (JSON or a signed JWT) must name the same subject, and its claims are added to the ID token's. A token that fails a check raises `OAuthTokenError` or `OAuthStateError`, both `OAuthClientError`.

`user_info.raw_data` holds every verified claim, so read a username or groups claim from there (`raw_data.get("groups")`). `email_verified` is the provider's claim; for a provider that verifies every email without saying so, pass `trust_email=True` (an explicit `false` stays false). Either way, read [Whose Email Is It?](#whose-email-is-it) before opening an existing account with it.

Give each issuer a `provider_id` of its own (32 characters at most), and change it if you change the issuer. The issuer itself isn't stored, and two issuers may use the same identifier for two people.

Build the provider once, at startup or on first use, and keep it: it caches the provider's keys.

## OAuthUserInfo

Returned from `handle_callback()`:

| Field | Type | Description |
|-------|------|-------------|
| `provider_id` | str | Provider name |
| `provider_user_id` | str | User ID at provider |
| `email` | str \| None | Email address |
| `email_verified` | bool | Whether email is verified |
| `display_name` | str \| None | User's display name |
| `avatar_url` | str \| None | Profile picture URL |
| `raw_data` | dict | Full provider response |
