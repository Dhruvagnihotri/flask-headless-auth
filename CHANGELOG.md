# Changelog

All notable changes to `flask-headless-auth`. Versions follow semver; while
the major version is 0, a minor bump (0.2 to 0.3) may change behavior, and
those changes are listed under "Upgrading".

## 0.3.1 (2026-12-12)

### Fixed
- **MySQL email misses no longer run an unindexed `lower(email)` full table scan.** `_find_user_model_by_email` skips the fallback `func.lower()` scan on MySQL and MariaDB (whose default collations are already case-insensitive on the indexed lookup) unless `AUTHSVC_EMAIL_LOWER_FALLBACK=True`.
- **Password reset token stays valid when `before_password_change` rejects.** `reset_password` now runs `verify_password_reset_token` and `before_password_change` before burning the reset token via `consume_password_reset_token`.
- **`AUTHSVC_CORS_ORIGINS=""` falls back to derived origins.** Empty or whitespace-only string configs are treated as unset, while an explicit empty list `[]` still disables CORS.
- **CSRF origin guard hardening.** Comparisons against `AUTHSVC_CORS_ORIGINS` and `AUTHSVC_CSRF_TRUSTED_ORIGINS` are case-insensitive, same-host matching verifies scheme as well as host, and `AUTHSVC_CSRF_EXEMPT_PATHS` enforces path segment boundaries.
- **App-provided `Limiter` instances enforce `AUTHSVC_RATE_LIMIT_*`.** When the host app initializes its own `Flask-Limiter` before `AuthSvc(app)`, `AuthSvc` adopts that initialized limiter instead of binding routes to the uninitialized package singleton.

## 0.3.0 (2026-12-12)

A security hardening release. Most changes are invisible to apps that use the
documented API, but several defaults got stricter. Read "Upgrading from 0.2.x"
before deploying.

### Upgrading from 0.2.x

Work through this list for each app. Items marked **action** need a config or
code change in most apps; the rest only matter if you relied on the old
behavior.

1. **CORS default (action).** `AUTHSVC_CORS_ORIGINS` used to default to
   `['*']` with credentials, which flask-cors served by reflecting any
   Origin: any website could read cookie-authenticated responses, including
   the tokens returned by `/token/refresh`. The default is now `None`, meaning
   "derive from `AUTHSVC_ALLOWED_REDIRECT_ORIGINS`, `AUTHSVC_ALLOWED_REDIRECT_URLS`,
   `POST_LOGIN_REDIRECT_URL` and `FRONTEND_URL`". Make sure every frontend
   origin is listed in one of those (or set `AUTHSVC_CORS_ORIGINS`
   explicitly). An explicit `'*'` is now served WITHOUT credentials and logs a
   warning. PATCH is now an allowed method; `X-Request-ID` is allowed and
   exposed by default (`AUTHSVC_CORS_EXTRA_ALLOW_HEADERS`,
   `AUTHSVC_CORS_EXPOSE_HEADERS`). CORS is still applied app wide, as before.
   The same origin list now also gates cookie-authenticated writes (see the
   CSRF origin check under Security): a POST/PUT/PATCH/DELETE that carries a
   JWT cookie from an origin that is not the API's own host or a listed
   origin gets 403 `csrf_origin_rejected`. If a legitimate frontend or tool
   starts getting that 403, add its origin to `AUTHSVC_CORS_ORIGINS` or
   `AUTHSVC_CSRF_TRUSTED_ORIGINS`.
2. **Redirect allowlist (action).** The OAuth `redirect_uri` and the
   password-reset `redirect_url` are always checked against the allowlist
   (union of `AUTHSVC_ALLOWED_REDIRECT_ORIGINS`, `AUTHSVC_ALLOWED_REDIRECT_URLS`
   and the origins of `POST_LOGIN_REDIRECT_URL`, `AuthSvc(post_login_redirect_url=...)`
   and `FRONTEND_URL`). 0.2.x only warned when `AUTHSVC_ALLOWED_REDIRECT_ORIGINS`
   was unset. A rejected OAuth value falls back to the post-login URL (keeping
   the popup's `oauth_nonce`); a rejected reset URL reaches
   `send_password_reset_email(user, token, redirect_url)` as `None`, so that
   hook must fall back to its own default. A startup warning is logged when
   only the post-login origin is allowed.
3. **MFA (action if any user has `mfa_enabled`).** Register a
   `send_mfa_code(user, code)` hook; without it `/login` answers
   `501 MFA_NOT_CONFIGURED` for MFA users (0.2.x claimed a code was sent but
   never created one, so those users could not log in at all). `/login` now
   returns `{mfa_required: true, mfa_ticket, message}`; send the ticket back to
   `/verify-mfa` together with the code (as `code`, `token` or `mfa_token`).
   The legacy `{email, token}` body still works. OAuth logins of MFA users no
   longer receive tokens or cookies from the callback: the redirect carries
   `mfa_required=1&mfa_ticket=...`, and `/oauth/exchange` returns the ticket.
   Frontends need `@headlesskits/react-headless-auth` with MFA ticket support
   for OAuth MFA. Unknown emails on `/verify-mfa` return 400 (not 404).
4. **Route rate limits (action: check the numbers).** With
   `RATELIMIT_ENABLED` (the default), `/login`, `/register`, `/verify-mfa`,
   `/oauth/exchange` and `/request-password-reset` have per-IP limits
   (`AUTHSVC_RATE_LIMIT_*`, set one to `None` to disable it). Also,
   `RATELIMIT_DEFAULT` is now actually honoured (it used to be overridden by a
   hard-coded 50000/day, 5000/hour); a list value such as
   `["1000 per minute", "20000 per hour"]` is joined into the single
   `"a; b"` string Flask-Limiter expects. Behind a proxy, apply
   `werkzeug.middleware.proxy_fix.ProxyFix` or every client shares one IP.
   Password reset emails to one account are limited to one per
   `AUTHSVC_PASSWORD_RESET_COOLDOWN_SECONDS` (60); suppressed requests get
   the same neutral 200.
5. **Failed-login lockout per account.** Besides the per-IP count
   (`AUTHSVC_MAX_LOGIN_ATTEMPTS`, 5), failed logins are counted per account
   (`AUTHSVC_MAX_LOGIN_ATTEMPTS_PER_ACCOUNT`, 10, in
   `AUTHSVC_LOGIN_ATTEMPT_WINDOW` minutes). A locked account answers 429
   `TOO_MANY_ATTEMPTS` even with the right password until the window passes
   or the password is reset.
6. **Client-writable fields (action if you have custom User columns).**
   `/update_user` only writes allowlisted profile fields (`first_name`,
   `last_name`, `phone_number`, `phone`, `date_of_birth`,
   `profile_picture_url`, `profile_picture`, `bio`, `occupation`, `address`,
   `city`, `state`, `country`, `zip_code`), and `/register` only persists
   `email`, `password` and the same fields. To let clients write your own
   columns, add them to `AUTHSVC_USER_EXTRA_UPDATABLE_FIELDS` (register and
   update) or `AUTHSVC_SIGNUP_EXTRA_FIELDS` (register only), or set them
   server side in a `before_signup` hook. `AUTHSVC_USER_UPDATABLE_FIELDS`
   still replaces the built-in list. Dropped fields are now named in a
   warning log line. `role_id`, `is_verified`, `provider`, `email`,
   `tenant_id` and similar can never be written by clients. A changed `email`
   on `/update_user` returns `400 USE_CHANGE_EMAIL`.
7. **Email normalization.** Emails are stripped and lowercased on register,
   login, password reset, MFA, change-email and OAuth, and
   `find_user_by_email` matches case-insensitively, so rows that 0.2.x stored
   with mixed case keep working. New rows are stored lowercase. If two
   existing rows differ only by case, the lower id wins. `g.oauth_user_email`
   is the account's stored email.
8. **Tokens of changed, deleted or banned users stop working everywhere.**
   AuthSvc now installs a flask-jwt-extended `user_lookup_loader` (unless the
   app registered its own, or sets `AUTHSVC_USER_LOOKUP_ON_REQUEST = False`).
   Every `@jwt_required()` route, including the app's own, answers
   `401 SESSION_INACTIVE` (cookies cleared) for a deleted or deactivated user,
   or when the token's `id` claim points at an account whose email no longer
   equals the token's `sub`. Banned users used to keep working access tokens
   until they expired, and admin routes answered 403; now it is 401. Tests
   that mint tokens for users that are not in the database will get 401.
   `get_jwt_identity()` still returns the email.
9. **Revoked sessions kill access tokens.** Logout, "log out everywhere",
   admin force-logout, password change/reset, single-session enforcement and
   inactivity or hard timeouts now invalidate the session's access tokens
   too, within `AUTHSVC_SESSION_CHECK_CACHE_SECONDS` (10) on other workers
   (`AUTHSVC_REJECT_REVOKED_SESSIONS = False` turns this off).
10. **Change email revokes every session.** After `/change-email` all of the
    user's sessions are revoked and the request's tokens blacklisted; the
    response carries fresh tokens on a new session (as before), so the
    calling client stays logged in and every other device must log in again.
11. **OAuth into an unverified password account.** When a provider-verified
    email matches an account that never verified its email, the OAuth
    identity claims it: the password is removed, every session revoked, the
    account marked verified, and `on_oauth_account_takeover(user, provider)`
    fires. Use `before_oauth_link(user, provider, profile)` (return False) to
    refuse instead.
12. **Google accounts without a verified flag.** A Google profile with no
    `verified_email` field is now treated as unverified unless the id_token
    says `email_verified: true` (0.2.x treated missing as verified).
13. **Microsoft work/school accounts (action for Entra ID tenants).** Their
    email is only trusted when the tenant asserts domain ownership (`xms_edov`
    optional claim) or for personal Microsoft accounts. Configure `xms_edov`
    in Entra, or set `AUTHSVC_MICROSOFT_TRUST_UNVERIFIED_EMAIL = True` and
    accept the takeover risk. Frontends should handle
    `?error=oauth_email_unverified`. Microsoft-created accounts are now marked
    verified and get first/last name from the id_token.
14. **OAuth login CSRF binding and PKCE.** `/login/<provider>` sets a
    short-lived HttpOnly cookie and the callback requires it, so the flow must
    start with a top-level navigation or popup to the backend (both React
    flows already do). Turn off with `AUTHSVC_OAUTH_BIND_STATE_TO_BROWSER = False`.
    PKCE S256 is sent to Google and Microsoft (`AUTHSVC_OAUTH_PKCE`).
15. **Error code rename.** The OAuth callback error `token_generation_failed`
    is now `oauth_token_generation_failed`. New OAuth errors:
    `oauth_link_denied`, `oauth_mfa_unavailable`.
16. **Error body additions.** Every JSON error now also has `code` and
    `message` (see "Added"). Tests asserting an exact error body need updating.
17. **RBAC decorators read the database.** `role_required_authsvc`,
    `roles_required`, `permission_required`, `permissions_required` and
    `any_permission` use the user's current `role_id` from the database, not
    the token's `role` claim, so a demotion applies immediately.
18. **Reserved token claims.** The `custom_access_token` hook can no longer
    change `id`, `role`, `session_id`, `type`, `jti`, `sub`, `exp`, `iat`,
    `nbf`, `fresh`, `csrf`, `iss` or `aud`.
19. **`delete-account`** requires `Content-Type: application/json` (415
    otherwise), as a CSRF guard.
20. **OAuth token transport (optional, recommended).** The default is still
    `'query'` (tokens in the redirect URL, logged as deprecated once at
    startup). Upgrade the frontend to `@headlesskits/react-headless-auth`
    1.3.0 first, then set `AUTHSVC_OAUTH_TOKEN_TRANSPORT = 'code'` (or
    `'fragment'`). The other order breaks 1.2.x frontends.

### Security

- Token identity: every token carries the user's `id`; refresh, `/user/@me`,
  `/update_user`, `/change-email`, `/delete-account`,
  `/resend-verification-email` and `/upload-profile-picture` resolve the user
  by that id and reject the token when the account's email no longer matches
  `sub` (legacy tokens without `id` fall back to the email). Before, a token
  minted before `/change-email` resolved to whoever registered the freed
  address next, and `/token/refresh` minted tokens for that new owner.
- `/token/refresh` rejects a session that belongs to another user
  (`touch_session` now checks ownership) and enforces the hard
  `AUTHSVC_SESSION_TIMEOUT_MINUTES` expiry, not just inactivity.
- Logout blacklists the refresh token sent with the request (cookie or
  `refresh_token` in the JSON body), so logout works without session
  tracking (`AUTHSVC_ENABLE_AUDIT=False`), where the refresh token used to
  stay valid for 30 days.
- Access tokens are rejected once their session is revoked or expired, and
  tokens of deleted or deactivated users are rejected on every request.
- OAuth: login CSRF protection (state bound to the browser with an HttpOnly
  SameSite=Lax cookie), PKCE S256, safe handling of unverified existing
  accounts, Google missing-verification fix, stripped client credentials.
- CORS never combines a wildcard with credentials.
- CSRF origin check (app wide). CORS cannot stop a plain cross-site
  `<form method="post">`, which skips preflight and carries the JWT cookies
  under `SameSite=None` (or from a sibling subdomain under `Lax`/`Strict`).
  Body-less endpoints such as `/logout`, OAuth-only account deletion, a
  flask-headless-payments `/cancel` and the app's own cookie-authenticated
  routes would act on it. Unsafe requests that carry a JWT cookie and no
  `Authorization` header must now come from the request's own host, a CORS
  origin or `AUTHSVC_CSRF_TRUSTED_ORIGINS`; otherwise they get 403
  `csrf_origin_rejected`. Requests with neither `Origin` nor `Referer`
  (non-browser clients) are allowed. `AUTHSVC_CSRF_ORIGIN_CHECK=False`
  disables it, `AUTHSVC_CSRF_EXEMPT_PATHS` exempts path prefixes.
- Per-route rate limits, per-account failed-login counting, per-recipient
  password-reset cooldown, and a dummy password hash check for unknown emails
  (login no longer leaks account existence through timing).
- RBAC decorators read roles from the database; `custom_access_token` can't
  overwrite reserved claims.
- From the earlier 0.3.0 work: OAuth `redirect_uri` and reset `redirect_url`
  always validated (and `validate_redirect_url` rejects userinfo, whitespace,
  control characters, backslashes and non-http(s) schemes); `/update_user`
  and `/register` allowlists; Microsoft "nOAuth" fix; Google
  `verified_email: false` rejected; atomic password-reset tokens with
  session revocation on reset and on password change; MFA codes with TTL,
  one live code per user and attempt cap; admin, RBAC and audit admin checks
  read the database; `/api/audit/activity-logs/resource/...` admin only;
  `delete-account` JSON-only; refresh refused for deleted or banned users;
  500 responses no longer leak exception text; a per-process cache miss no
  longer counts as "not blacklisted".

### Added

- `code` and `message` on every JSON error from this package, next to the
  unchanged `error` (`flask_headless_auth.utils.errors`, enforced by an
  `after_request` hook on every package blueprint). flask-jwt-extended errors
  keep `msg` and gain `error`/`code`/`message` (`token_expired`,
  `token_invalid`, `token_missing`, `token_revoked`, `session_inactive`).
  Package routes answer rate limits with JSON `429 rate_limited`.
- `expires_in` and `access_token_expires_at` in every token response (login,
  register, refresh, `/oauth/exchange`, `/verify-mfa`, change-email) in all
  delivery modes, so cookie-mode clients can refresh proactively.
  `create_tokens_for_user()` returns them too.
- `mfa_ticket` (signed, single purpose, `AUTHSVC_MFA_TICKET_TTL`); MFA for
  OAuth logins and `/oauth/exchange`.
- `flask_headless_auth.get_current_user()` (dict) and
  `resolve_user_from_claims(claims)`; `flask_jwt_extended.current_user` is
  the User model instance.
- Hooks: `before_oauth_link(user, provider, profile)` (return False to
  refuse), `on_oauth_account_takeover(user, provider)`,
  `on_user_created(user, method)` (fires for `/register` with `'password'`
  and for OAuth-created accounts with the provider name; `after_signup` is
  unchanged). `before_signup` may return a dict of overrides.
- `AuthSvc.register_oauth_provider(name, authorize_url=..., token_url=...,
  userinfo_url=..., scopes=..., profile_mapper=...)` for app-defined OAuth 2.0
  / OIDC providers, served at `/login/<name>` and `/auth/<name>/callback`.
- `AuthSvc(user_repository=...)` to inject a custom data-access object.
- `AuthSvc.purge_expired_oauth_codes()` and opportunistic purging of burned
  one-time OAuth codes from the blacklist table.
- `normalize_email`, `error_response` exports.
- From the earlier 0.3.0 work: `AUTHSVC_OAUTH_TOKEN_TRANSPORT`
  (`query`/`fragment`/`code`) and `POST /oauth/exchange`;
  `GET /oauth/providers`; the `send_mfa_code` hook; firing of
  `before_token_refresh`, `after_token_refresh`, `before_logout`,
  `after_logout`, `before_password_change`, `after_password_change`,
  `before_mfa_verify`, `after_mfa_verify` and `on_oauth_login` (returning
  users only); exports `get_allowed_redirect_origins`, `is_valid_email_format`,
  `get_provider_status`.

### Changed

- OAuth-created accounts get `AUTHSVC_DEFAULT_ROLE_ID` when the app sets it
  (it then applies to local signups too); unset keeps the old defaults
  (local `None`, OAuth `2`).
- A rejected OAuth `redirect_uri` keeps its `oauth_nonce` on the fallback URL
  (popup sign-ins used to hang).
- `/oauth/providers` lists app-registered providers.
- From the earlier 0.3.0 work: OAuth callbacks never return 500 and redirect
  with `?error=oauth_*`; unconfigured providers answer 503 JSON to fetch/XHR
  and redirect navigations; redirect URLs keep their own path and query;
  stricter shared email format validation; `requests` is a declared
  dependency; provider HTTP calls time out after 10s; version comes from
  `__version__.py`.

### Fixed

- `before_signup` hook values that equal the client's value are no longer
  dropped (the old `is not` identity check failed for small ints and
  interned strings).
- `touch_session` ignored the hard session timeout.
- The `/oauth/exchange` docstring claimed rate limits that did not exist;
  they exist now.
- From the earlier 0.3.0 work: `RATELIMIT_DEFAULT` honoured; MFA logins
  complete; session `is_current` and "revoke all except current" match on
  `session_id`; refresh-rotation race handled; `verify_password` never 500s;
  malformed JSON and bad pagination no longer 500; failed commits roll back;
  cache invalidation uses `cache_key_prefix`; extra `AuthSvc` kwargs no longer
  crash `configure_oauth`; `date_of_birth` stored as a date.

### New configuration keys (defaults)

| Key | Default |
|---|---|
| `AUTHSVC_CORS_ORIGINS` | `None` (derived; was `['*']`) |
| `AUTHSVC_CORS_EXTRA_ALLOW_HEADERS` | `[]` |
| `AUTHSVC_CORS_EXPOSE_HEADERS` | `['Authorization', 'Content-Type', 'X-Request-ID']` |
| `AUTHSVC_CSRF_ORIGIN_CHECK` | `True` |
| `AUTHSVC_CSRF_TRUSTED_ORIGINS` | `[]` |
| `AUTHSVC_CSRF_EXEMPT_PATHS` | `[]` |
| `AUTHSVC_OAUTH_BIND_STATE_TO_BROWSER` | `True` |
| `AUTHSVC_OAUTH_PKCE` | `True` |
| `AUTHSVC_OAUTH_TOKEN_TRANSPORT` | `'query'` |
| `AUTHSVC_OAUTH_CODE_TTL` | `60` |
| `AUTHSVC_OAUTH_CODE_PURGE_INTERVAL` | `600` |
| `AUTHSVC_MFA_CODE_TTL` | `300` |
| `AUTHSVC_MFA_MAX_ATTEMPTS` | `5` |
| `AUTHSVC_MFA_TICKET_TTL` | `300` |
| `AUTHSVC_USER_LOOKUP_ON_REQUEST` | `True` |
| `AUTHSVC_REJECT_REVOKED_SESSIONS` | `True` |
| `AUTHSVC_SESSION_CHECK_CACHE_SECONDS` | `10` |
| `AUTHSVC_MAX_LOGIN_ATTEMPTS_PER_ACCOUNT` | `10` |
| `AUTHSVC_RATE_LIMIT_LOGIN` | `'20 per minute; 200 per hour'` |
| `AUTHSVC_RATE_LIMIT_REGISTER` | `'10 per minute; 100 per hour'` |
| `AUTHSVC_RATE_LIMIT_VERIFY_MFA` | `'10 per minute; 50 per hour'` |
| `AUTHSVC_RATE_LIMIT_OAUTH_EXCHANGE` | `'30 per minute'` |
| `AUTHSVC_RATE_LIMIT_PASSWORD_RESET` | `'5 per minute; 30 per hour'` |
| `AUTHSVC_PASSWORD_RESET_COOLDOWN_SECONDS` | `60` |
| `AUTHSVC_USER_EXTRA_UPDATABLE_FIELDS` | `None` |
| `AUTHSVC_SIGNUP_EXTRA_FIELDS` | `None` |
| `AUTHSVC_USER_UPDATABLE_FIELDS` | unset (built-in profile fields) |
| `AUTHSVC_DEFAULT_ROLE_ID` | unset (local `None`, OAuth `2`) |
| `AUTHSVC_MICROSOFT_TRUST_UNVERIFIED_EMAIL` | `False` |

### Known limitations

- `/change-email` switches the login email immediately, before the new
  address is verified. Keeping it as "pending" until confirmation needs a
  new column, which would break existing schemas; it is deferred. The
  current mitigations are the password re-check, revoking every session, and
  the OAuth takeover rule for unverified accounts.
- The session liveness check is cached per process for
  `AUTHSVC_SESSION_CHECK_CACHE_SECONDS`, so a revocation on one worker takes
  up to that long to reach the others.
- Burned access/refresh token jtis in the blacklist table are not purged
  (only one-time OAuth codes are).
