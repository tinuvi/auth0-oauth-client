# Auth0 OAuth Client

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=tinuvi_auth0-oauth-client&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=tinuvi_auth0-oauth-client)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=tinuvi_auth0-oauth-client&metric=coverage)](https://sonarcloud.io/summary/new_code?id=tinuvi_auth0-oauth-client)

A Django-focused Auth0 integration providing automated OIDC flows, account linking, and connected account (My Account API). It's been created to support the [Auth0 Token Vault](https://auth0.com/docs/secure/call-apis-on-users-behalf/token-vault) feature, which requires Connected Accounts flow.

It's an opinionated library focused on the needs of our own products. Feel free to fork it and adapt it to your needs.

## Rules

The [`sample_app`](./samples) demonstrates how to use the library. It implements the following rules:

- Only required scopes are requested for social connections.
- Additional scopes are requested during the [connected account request flow](https://auth0.com/docs/api/myaccount/create-connected-account-request) (progressive consent).
- A login is never merged into another existing account without authenticating that account too, except between two social accounts whose emails are both verified. "Verified" means the Auth0 user's `email_verified` is exactly `true`; a missing, `null` or non-boolean value counts as not verified.
- If a user signs up with an email/password, logs out, and later logs in using a social connection with that same email, the accounts are **not** linked automatically, even when the password account's email is verified. The user confirms once by logging in with the email and password (the pending linking flow), and the email/password account remains the primary account. Otherwise anyone who pre-registers a password account with someone else's email would receive that person's social login.
- If a user signs up via social, logs out, and later tries to log in with a password using the same email, they'll need to re-authenticate with the original social provider to link the accounts. The primary account is the social one.
- If a user signs up via social and later logs in with another social connection that has the same email, the accounts are linked automatically only when both emails are verified and exactly one other account matches. Otherwise the user confirms by re-authenticating with the existing account. When more than one account matches, a warning is logged and nothing is linked automatically.
- Linking only ever merges the newer account into the older one, because the existing account always remains the primary account. When the other account was created **after** the account being logged into (both `created_at` values known), nothing is linked or proposed, whatever the providers, and the user signs in to the account she used. Equal or unknown dates follow the rules above.
    - A password login that finds a newer social account: that social user exists only because an earlier social login was not linked (rule above), so confirming with it would move the password identity into an empty account.
    - A social login that finds a newer password account: someone registered that password account later with the same email, possibly not the owner of the email, so confirming with it would move the social identity, and everything the app keyed on it, into that account.
- A search result whose own email does not match the login's email (ignoring case) is ignored.
- A connected account can lead to an automatic link. The library stores it with the email the user was **logged in with** when connecting, not the email of the connected provider account.
    - Consider the following scenario:
        - A user logs in with Facebook as `xpto@acme.com` and connects Google with `qwerty@gmail.com`. The connected account is stored with `xpto@acme.com`.
        - Later, a different Auth0 user logs in with Google as `xpto@acme.com`. It is linked into the Facebook account, which remains the primary account, only if that login's email is verified and the owner, read fresh from the Management API, is still a social account whose email equals `xpto@acme.com` (case-insensitive), is verified and is not newer than the logged-in account.
        - Logging in with `qwerty@gmail.com` does not match the connected account.
        - When the owner is an email/password account, or any of these conditions fails, the connected account is left untouched and the rules above decide.

## Upgrading to 0.8.0

- Python 3.14 is now the minimum version. Python 3.12 and 3.13 users should stay on 0.7.x.
- Django 6 is supported. Django 5.2 (5.2.9 or higher) still works.
- The ID columns always use `uuid7`. Before, Python 3.12 and 3.13 used `uuid4`. No migration is needed: the column type is the same, and existing `uuid4` IDs remain valid. Only new rows get a `uuid7`.

## Upgrading to 0.7.2

0.7.2 is a security fix. It changes what `verify_account_linking` decides, not its signature, its result shape or the pending payload keys:

- A social login is no longer linked automatically into an email/password account, verified or not. It returns `is_pending_account_linking: True`, and the user confirms by logging in with the email and password. Before, anyone who pre-registered a password account with someone else's email received that person's social login the first time it was used.
- Automatic linking requires two social accounts with verified emails, in the search and in the connected-account branch.
- Nothing is linked or proposed when the matching account is newer than the account being logged into, whatever the providers (see [Rules](#rules)).
- The pending payload's `primary_provider_friendly_name` for `auth0` is now `e-mail e senha` (it was `email e senha`). A page that compares this value must accept both while sessions created before the upgrade still carry the old one; `primary_provider` (`auth0`) is the stable key to branch on.
- A provider without a friendly name no longer raises `KeyError`: the pending payload shows its raw name.

The commits are marked breaking (`!`) because callers observe different decisions. The release is still a patch so that every consumer pinned with `~=0.7.N`, which excludes 0.8, receives the security fix without changing its pin. The new outcomes are the pending path and "no linking", which every caller already handles. [SemVer](https://semver.org/#spec-item-4) also allows anything to change while the major version is zero.

## Why did we build this?

Auth0 used to be the 'Stripe of Identity' sort of thing, known for its great developer experience. Lately, I’m not so sure. I almost gave up on it, but after finding some workarounds, I decided to build this library. I’m sharing it because seeing these issues go unaddressed hurts my software developer soul. 😬

Read the following Auth0 Community Questions for more details:

- [Auth0 Fails to Store Refresh Tokens for Linked Accounts](https://community.auth0.com/t/auth0-fails-to-store-refresh-tokens-for-linked-accounts/196953?u=tinuvi.solutions).
- [I had built an integration using Token Vault, and it stopped. Understand why](https://community.auth0.com/t/ms-agent-framework-and-python-use-the-auth0-token-vault-to-call-third-party-apis/193959/4?u=tinuvi.solutions).

At the time of writing this README (2026-02-13), [My Account API is not GA yet](https://auth0.com/docs/api/myaccount/). It means this library might eventually break if Auth0 changes its API, again. 😐

## Quick Start

### 1. Install the library

Add `auth0_oauth_client` to your project dependencies. The library requires:

- Python 3.14+
- Django 5.2.9+ or 6.x
- `requests`
- `PyJWT`
- `auth0-python`

### 2. Add to `INSTALLED_APPS`

```python
INSTALLED_APPS = [
    # ...
    "auth0_oauth_client",
]
```

The library ships with Django models (`AccountLinking`, `ConnectedAccount`,
`AccountToken`), so run migrations after installing:

```bash
python manage.py migrate
```

### 3. Configure settings

Add the `AUTH0_OAUTH_CLIENT` dict to your Django settings:

```python
AUTH0_OAUTH_CLIENT = {
    "auth0_domain": "your-tenant.auth0.com",
    "auth0_management_api_domain": "your-tenant.auth0.com",
    "client_id": "your_client_id",
    "client_secret": "your_client_secret",
    "connections_for_account_linking": ["google-oauth2", "Username-Password-Authentication"],
    # Optional
    "authorization_params": {
        "scope": "openid profile email offline_access",
        "audience": "https://your-api.example.com",
    },
    "custom_scopes": {
        "google-oauth2": [
            "https://www.googleapis.com/auth/calendar",
            "https://www.googleapis.com/auth/userinfo.email",
        ],
    },
    "pushed_authorization_requests": False,
}
```

### 4. Create views and wire URLs

The library does **not** ship with views or URL patterns. You implement them in your Django app using the
`auth_client` singleton. See the [API Reference](#api-reference) below and the [
`sample_app`](./samples) for a full working example.

```python
from auth0_oauth_client import auth_client
from django.shortcuts import redirect
from django.urls import reverse


def login_view(request):
    callback_url = request.build_absolute_uri(reverse("auth:callback"))
    flow_url = auth_client.start_login(request, callback_url)
    return redirect(flow_url)


def callback_view(request):
    callback_url = request.build_absolute_uri(request.get_full_path())
    auth_client.complete_login(request, callback_url)
    return redirect("/dashboard/")


def logout_view(request):
    return_to = request.build_absolute_uri("/")
    logout_url = auth_client.logout(request, return_to=return_to)
    return redirect(logout_url)
```

## Settings Reference

All settings live under the `AUTH0_OAUTH_CLIENT` dictionary in your Django settings module.

### Required keys

| Key                               | Type        | Description                                                                                                                                                                                       |
|-----------------------------------|-------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `auth0_domain`                    | `str`       | Your Auth0 tenant domain (e.g. `"acme.us.auth0.com"`). Used for OAuth endpoints and the MyAccount API.                                                                                            |
| `auth0_management_api_domain`     | `str`       | Domain for the Auth0 Management API. Often the same as `auth0_domain`, but can differ if you use a custom domain for login vs management.                                                         |
| `client_id`                       | `str`       | The Client ID of your Auth0 application.                                                                                                                                                          |
| `client_secret`                   | `str`       | The Client Secret of your Auth0 application. Used for token exchange and M2M grants.                                                                                                              |
| `connections_for_account_linking` | `list[str]` | List of Auth0 connection names you have in your account (e.g. `["google-oauth2", "Username-Password-Authentication"]`). The library uses this to decide when to trigger the account linking flow. |

### Optional keys

| Key                             | Type                   | Default | Description                                                                                                                                                                                       |
|---------------------------------|------------------------|---------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `audience`                      | `str`                  | `None`  | Default API audience for access tokens.                                                                                                                                                           |
| `authorization_params`          | `dict`                 | `{}`    | Default parameters sent on every `/authorize` call. Typically contains `scope` and `audience`. The `scope` value can be a string or a dict mapping audiences to scope strings.                    |
| `pushed_authorization_requests` | `bool`                 | `False` | Whether to use Pushed Authorization Requests (PAR).                                                                                                                                               |
| `custom_scopes`                 | `dict[str, list[str]]` | `{}`    | Connection-specific scopes for the Connected Accounts flow. Keyed by connection name (e.g. `"google-oauth2"`), with a list of OAuth scopes. These are merged with any scopes passed at call time. |

> **Derived setting:** `my_account_audience` is automatically set to
`https://{auth0_domain}/me/` and used for all MyAccount API calls.

## API Reference

Import the singleton client:

```python
from auth0_oauth_client import auth_client
```

### Login / Logout

#### `auth_client.start_login(request, redirect_uri, authorization_params=None) -> str`

Generates a PKCE code verifier/challenge and random state, stores the transaction in the Django session, and returns the Auth0
`/authorize` URL to redirect the user to.

| Parameter              | Type           | Description                                                                                         |
|------------------------|----------------|-----------------------------------------------------------------------------------------------------|
| `request`              | `HttpRequest`  | The current Django request.                                                                         |
| `redirect_uri`         | `str`          | The absolute callback URL Auth0 will redirect to after authentication.                              |
| `authorization_params` | `dict \| None` | Extra query parameters to include in the `/authorize` URL (e.g. `{"connection": "google-oauth2"}`). |

**Returns:** Authorization URL (`str`).

```python
callback_url = request.build_absolute_uri(reverse("auth:callback"))
flow_url = auth_client.start_login(request, callback_url)
return redirect(flow_url)
```

---

#### `auth_client.complete_login(request, callback_url) -> dict`

Validates the `state` parameter, exchanges the authorization `code` for tokens via PKCE, decodes the ID token to extract
`userinfo`, and stores the session. Also creates/updates an `AccountToken` record for account linking.

| Parameter      | Type          | Description                                                                                                   |
|----------------|---------------|---------------------------------------------------------------------------------------------------------------|
| `request`      | `HttpRequest` | The current Django request.                                                                                   |
| `callback_url` | `str`         | The full callback URL including query parameters (use `request.build_absolute_uri(request.get_full_path())`). |

**Returns:** Token set dict containing `access_token`, `id_token`, `refresh_token`, `userinfo`, `expires_at`, etc.

**Raises:** `MissingRequiredArgumentOauthClientError` if `code` or `state` is missing.
`ApiOauthClientError` on state mismatch or token exchange failure.

```python
callback_url = request.build_absolute_uri(request.get_full_path())
auth_client.complete_login(request, callback_url)
```

---

#### `auth_client.logout(request, return_to=None) -> str`

Clears the library's session data from the Django session and returns the Auth0 `/v2/logout` URL.

| Parameter   | Type          | Description                                       |
|-------------|---------------|---------------------------------------------------|
| `request`   | `HttpRequest` | The current Django request.                       |
| `return_to` | `str \| None` | URL the user is redirected to after Auth0 logout. |

**Returns:** Auth0 logout URL (`str`).

```python
logout_url = auth_client.logout(request, return_to=request.build_absolute_uri("/"))
django_logout(request)  # Also clear Django's own session
return redirect(logout_url)
```

---

#### `auth_client.get_idp_username(request) -> str | None`

Returns the Auth0 user ID (`sub` claim) from the current session, or `None` if there is no session.

---

#### `auth_client.get_refresh_token(request) -> str | None`

Returns the refresh token from the current session, or `None` if there is no session.

### Connected Accounts (MyAccount API)

These methods manage connected accounts through the [Auth0 MyAccount API](https://auth0.com/docs/api/myaccount/), enabling features like Token Vault.

#### `auth_client.start_connect_account(request, connection, redirect_uri, scopes=None, authorization_params=None) -> str`

Initiates the connected account flow. Gets an access token for the MyAccount API, calls the connect endpoint, and returns the URL to redirect the user to.

| Parameter              | Type                | Description                                                              |
|------------------------|---------------------|--------------------------------------------------------------------------|
| `request`              | `HttpRequest`       | The current Django request.                                              |
| `connection`           | `str`               | The connection name (e.g. `"google-oauth2"`).                            |
| `redirect_uri`         | `str`               | Callback URL after the connection flow completes.                        |
| `scopes`               | `list[str] \| None` | Additional scopes to request. Merged with `custom_scopes` from settings. |
| `authorization_params` | `dict \| None`      | Extra parameters for the authorization request.                          |

**Returns:** Connect URL (`str`) to redirect the user to.

**Raises:** `MissingRequiredArgumentOauthClientError` if `redirect_uri` is empty.

```python
callback_url = request.build_absolute_uri(reverse("auth:callback"))
flow_url = auth_client.start_connect_account(
    request,
    connection="google-oauth2",
    redirect_uri=callback_url,
    scopes=["https://www.googleapis.com/auth/calendar"],
)
return redirect(flow_url)
```

---

#### `auth_client.complete_connect_account(request, callback_url) -> dict`

Completes the connected account flow. Validates the `state` and
`connect_code`, calls the MyAccount API completion endpoint, and stores a `ConnectedAccount` record.

| Parameter      | Type          | Description                                       |
|----------------|---------------|---------------------------------------------------|
| `request`      | `HttpRequest` | The current Django request.                       |
| `callback_url` | `str`         | The full callback URL including query parameters. |

**Returns:** Connected account metadata dict (contains `id`, `connection`, etc.).

**Raises:** `MissingRequiredArgumentOauthClientError`, `ApiOauthClientError`.

```python
# In your callback view, check for connect_code to distinguish from login
if "connect_code" in request.GET:
    auth_client.complete_connect_account(request, callback_url)
```

---

#### `auth_client.list_connected_accounts(request) -> list[ConnectedAccountResponse]`

Lists all connected accounts for the authenticated user via the MyAccount API. Requires the
`read:me:connected_accounts` scope.

---

#### `auth_client.list_connected_account_connections(request) -> list[AvailableConnection]`

Lists all available connections that can be used for connected accounts. Requires the
`read:me:connected_accounts` scope.

---

#### `auth_client.delete_connected_account(request, connected_account_id: str) -> None`

Deletes a connected account by its ID, both from Auth0 and from the local database. Requires the
`delete:me:connected_accounts` scope.

**Raises:** `MissingRequiredArgumentOauthClientError` if `connected_account_id` is empty.

### Account Linking

These methods handle automatic and manual account linking when users sign in with multiple identity providers that share the same email.

#### `auth_client.verify_account_linking(request) -> VerifyAccountLinkingResult`

Checks whether the current login requires account linking, following the [Rules](#rules):

- **Automatic link:** only when the current account and the matching account are both social accounts with verified
  emails, and the matching account is not newer. The accounts are merged and linked in Auth0, and the session switches
  to the primary account.
- **Pending linking:** every other match (including any social login into an older email/password account) stores a
  pending linking payload in the session and returns `is_pending_account_linking: True`, requiring the user to confirm
  by re-authenticating with the existing account (`primary_provider` / `primary_provider_friendly_name`, e.g. `auth0` /
  `e-mail e senha`; a provider without a friendly name shows its raw name).
- **No linking:** no other account with the same email matches; the current account already has at least as many
  identities as there are connections in `connections_for_account_linking` (only the identity count is compared, not
  which connections they belong to); or the matching account was created after the current one.

A matching connected account is checked only for a verified social login, against a fresh Management API read of its
owner that bypasses the `get_user_by_id` cache. If that read fails with an Auth0 API error (for example the owner was
deleted), the connected account is skipped and the search decides. Unknown or malformed `email_verified` and
`created_at` values never cause an automatic link nor an exception. Automatic links, withheld automatic links and
skipped linkings are logged at `INFO` (several matching accounts, ignored search results and a failed owner read at
`WARNING`) on the `auth0_oauth_client` logger, with user IDs only.

**Returns:** `{"is_pending_account_linking": bool, "is_account_linked": bool}`.

---

#### `auth_client.complete_account_linking(request) -> CompleteAccountLinkingResult | None`

Completes a pending account linking flow (the manual confirmation path). Verifies the user re-authenticated with the correct account, merges metadata, links the accounts in Auth0, and updates local records.

**Returns:** `{"success": True}` on success,
`{"success": False, "used_different_account": True}` if the wrong account was used, or
`None` if there was no pending linking.

---

#### `auth_client.pending_account_linking(request) -> AccountLinkingPayload | None`

Returns the pending account linking payload from the session, or
`None` if there is no pending flow. Useful for rendering a confirmation page.

---

#### `auth_client.cancel_account_linking(request) -> None`

Cancels a pending account linking flow by removing the payload from the session.

### Token Management

#### `auth_client.get_access_token_for_connection_using_user_refresh_token(refresh_token, connection: str) -> GoogleTokenResult`

Exchanges a user's refresh token for a connection-specific access token using the [federated connection access token](https://auth0.com/docs/secure/call-apis-on-users-behalf/token-vault) grant. This is the core mechanism for calling third-party APIs (e.g. Google, Facebook) on behalf of the user.

| Parameter       | Type  | Description                                   |
|-----------------|-------|-----------------------------------------------|
| `refresh_token` | `str` | The user's Auth0 refresh token.               |
| `connection`    | `str` | The connection name (e.g. `"google-oauth2"`). |

**Returns:** Dict with `access_token`, `expires_in`, and `scope`.

**Raises:** `FederatedConnectionRefreshTokenNotFound` when Auth0 responds HTTP 401 with `error == "federated_connection_refresh_token_not_found"` — i.e. the federated refresh token is gone from the Token Vault and the user must reconnect. Catch this precise type instead of string-matching; it exposes the stable machine code on `.error`/`.code` and preserves the original `Auth0Error` on `.cause`. Other `Auth0Error`s propagate unchanged.

```python
from auth0_oauth_client.errors import FederatedConnectionRefreshTokenNotFound

refresh_token = request.user.youruser.idp_refresh_token
try:
    result = auth_client.get_access_token_for_connection_using_user_refresh_token(
        refresh_token, "google-oauth2"
    )
except FederatedConnectionRefreshTokenNotFound:
    ...  # prompt the user to reconnect their Google account
# Use result["access_token"] to call Google APIs
```

---

#### `auth_client.list_federated_connections_tokensets(user_id: str) -> list[dict]`

Lists the federated-connection tokensets stored in the Token Vault for a user, via the Management API (`GET /api/v2/users/{id}/federated-connections-tokensets`). Uses the application's own M2M credentials, so it works even when the user's federated refresh token is missing — useful to proactively detect a vault that no longer holds a given connection.

| Parameter | Type  | Description                                    |
|-----------|-------|------------------------------------------------|
| `user_id` | `str` | The Auth0 user ID (e.g. `"google-oauth2\|123"`). |

**Returns:** The raw list of tokenset dicts; each carries a `connection` (e.g. `"google-oauth2"`).

---

#### `auth_client.get_user_by_id(user_id: str) -> dict`

Fetches the full user profile from the Auth0 Management API using an M2M (client credentials) token. The M2M token is cached automatically. Results are cached for 24 hours and invalidated when `_update_user` is called for the same user.

| Parameter | Type  | Description                                 |
|-----------|-------|---------------------------------------------|
| `user_id` | `str` | The Auth0 user ID (e.g. `"auth0\|abc123"`). |

**Returns:** Full Auth0 user profile dict including `identities`, `email`, `user_metadata`, etc.

---

#### `auth_client.get_user_info(request) -> dict | None`

Returns the `userinfo` payload from the current session, or `None` if no session exists.

| Parameter | Type          | Description          |
|-----------|---------------|----------------------|
| `request` | `HttpRequest` | The Django request.  |

**Returns:** The `userinfo` dict from the session (decoded from the ID token at login), or `None`.

---

### Health checks / readiness probes

#### `auth_client.ping(*, timeout: float = 5.0, required_scopes: Iterable[str] = ()) -> dict`

Readiness probe for the Auth0 Management API integration. In a single round-trip to `/oauth/token`, verifies that:

1. `client_id` + `client_secret` can mint an M2M token for the Management API audience.
2. The issued token's `iss` and `aud` claims match the configured tenant.
3. The token's `scope` claim contains every entry in `required_scopes`.

**Always bypasses the M2M token cache and never writes to it**, so credential rotation and scope drift are detected on every probe without disturbing production token TTLs.

Auth0 silently drops unauthorized scopes from the token response rather than erroring, so inspecting the issued JWT's `scope` claim is the only way to verify the full grant in a single call.

| Parameter         | Type            | Description                                                                                                          |
|-------------------|-----------------|----------------------------------------------------------------------------------------------------------------------|
| `timeout`         | `float`         | HTTP timeout in seconds for the token request. Defaults to `5.0`.                                                    |
| `required_scopes` | `Iterable[str]` | Scopes the caller's project needs granted on its M2M client_grant. Empty (default) skips the scope check.            |

**Returns:** `{"ok": True, "expires_in": int, "granted_scopes": list[str], "latency_ms": int}`.

**Raises:** `Auth0PingError` with one of three `stage` values:

| `stage`        | Populates                  | Remediation                                                                                       |
|----------------|----------------------------|---------------------------------------------------------------------------------------------------|
| `m2m_token`    | `status_code` (when HTTP)  | Check `client_id`/`client_secret`; confirm M2M app is authorized for the Management API audience. |
| `token_claims` | —                          | Check `auth0_management_api_domain` matches what Auth0 actually issues.                           |
| `scope_grant`  | `missing_scopes` (frozenset) | Grant the listed missing scopes on the M2M `client_grant`.                                      |

Example: a `django-health-check` backend that asserts the project's full M2M scope grant on every probe.

```python
import logging

from auth0_oauth_client import auth_client, Auth0PingError
from health_check.backends import BaseHealthCheckBackend
from health_check.exceptions import ServiceUnavailable

_logger = logging.getLogger("yourapp")

# Source of truth for these scopes: the project's Terraform `auth0_client_grant`.
_REQUIRED_M2M_SCOPES = frozenset({
    "read:users",
    "read:users_app_metadata",
    "update:users",
})


class Auth0HealthCheck(BaseHealthCheckBackend):
    critical_service = True

    def check_status(self):
        try:
            auth_client.ping(timeout=5.0, required_scopes=_REQUIRED_M2M_SCOPES)
        except Auth0PingError as exc:
            _logger.exception("Auth0 healthcheck failed at stage %s", exc.stage)
            detail = f"Auth0 {exc.stage} check failed"
            if exc.missing_scopes:
                detail += f" (missing: {sorted(exc.missing_scopes)})"
            self.add_error(ServiceUnavailable(detail), exc)
```