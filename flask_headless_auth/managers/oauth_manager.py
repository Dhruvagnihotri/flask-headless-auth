import base64
import json
import logging
import time
import requests
from flask import request, url_for, jsonify, make_response, current_app, g
from sqlalchemy.exc import IntegrityError, OperationalError
from flask_headless_auth.oauth.providers import (
    oauth_clients, is_provider_configured, get_provider_credentials,
)
from flask_headless_auth.interfaces import UserDataAccess
from flask_headless_auth.oauth.stateless_handler import StatelessOAuthStateHandler
from flask_headless_auth.utils.redirect import resolve_redirect_url, append_query_params

logger = logging.getLogger(__name__)


# MySQL error codes that mean "the connection itself died or never opened" -
# confirmed from real PDFCourt production incidents (2003, 2013) plus the
# same family's documented sibling (2006). Deliberately NOT a bare
# OperationalError catch: pymysql also raises this class for access-denied
# (1045), too-many-connections (1040), and lock-wait-timeout (1205) - none
# of those are helped by a retry, and retrying "too many connections" during
# a real connection storm would add load at the worst possible moment.
_TRANSIENT_MYSQL_CONNECTION_ERROR_CODES = {2003, 2006, 2013}


def _is_transient_connection_error(exc: OperationalError) -> bool:
    orig = getattr(exc, 'orig', None)
    code = orig.args[0] if orig is not None and getattr(orig, 'args', None) else None
    return code in _TRANSIENT_MYSQL_CONNECTION_ERROR_CODES


def _call_with_db_retry(fn, user_data_access, *, retries=1, backoff_seconds=0.3):
    """
    Retry fn() on a transient connection-level OperationalError (dropped
    connection / handshake timeout to a remote DB-as-a-service host, not a
    logic error) - see _is_transient_connection_error for exactly which
    error codes qualify.

    Confirmed recurring in production (PDFCourt, 2026-09-25/28/29):
    `pymysql.err.OperationalError` (2003 "handshake operation timed out",
    2013 "Lost connection to MySQL server during query") hit google_callback
    directly, 500ing a real user's login with no recovery. pool_pre_ping
    (already configured app-wide) only tests an EXISTING pooled connection
    before handing it out - it can't help when a connection dies mid-query,
    or when opening a brand-new replacement connection itself times out on
    the handshake. Only an application-level retry closes that gap.

    Takes `user_data_access` rather than its `.db.session` directly, and
    only reaches for `.db.session` inside the except block (never on the
    happy path) - some consuming app's custom UserDataAccess implementation
    might not have a `.db` attribute at all, and eagerly evaluating it on
    every single login (success or not) would turn a login-time
    AttributeError into a hard failure for every OAuth login on that app,
    not just the rare transient-error path this is meant to protect.

    retries=1 (not higher): pdfwiz's gunicorn config pairs a 30s MySQL
    read_timeout with only a 30s default worker timeout (its own Procfile) -
    a second retry on a mid-query read-timeout failure (3 x 30s = 90s)
    would get the worker killed before it could even finish, making the
    extra attempt pure downside. One retry covers the observed failure
    shape (a single dead pooled connection) without that risk.
    """
    last_exc = None
    for attempt in range(retries + 1):
        try:
            return fn()
        except OperationalError as e:
            if not _is_transient_connection_error(e):
                raise
            last_exc = e
            session = getattr(getattr(user_data_access, 'db', None), 'session', None)
            if session is not None:
                try:
                    session.rollback()
                except Exception as rollback_exc:
                    logger.warning(
                        f"[StatelessOAuth] rollback() itself failed while recovering "
                        f"from a transient DB error: {rollback_exc}"
                    )
            if attempt < retries:
                logger.warning(
                    f"[StatelessOAuth] Transient DB connection error on attempt "
                    f"{attempt + 1}/{retries + 1}, retrying: {getattr(e, 'orig', e)}"
                )
                time.sleep(backoff_seconds)
    raise last_exc


def _find_or_create_oauth_user(user_data_access, email, user_data):
    """
    Find a user by email, creating one if none exists - safe against the
    concurrent-request race where two OAuth callbacks for the same email
    (e.g. a double-clicked "Sign in with Google", or a silent re-auth firing
    while a previous one is still in flight) both see find_user_by_email
    return None and both attempt create_user.

    Confirmed happening in production (2026-09-24, PDFCourt): an EXISTING
    user with an active trial got a 500 from a duplicate-key IntegrityError
    on the email unique index during google_callback, immediately followed
    by "This Session's transaction has been rolled back due to a previous
    exception during flush" on a later, unrelated request - this code had
    no rollback() anywhere, so the session stayed poisoned until something
    else's request finally rolled it back.

    Pre-checking with find_user_by_email (still done by the caller, for the
    common non-racing path) can never fully close this gap on its own -
    there's always a window between that read and the insert. The DB's own
    unique constraint is the real source of truth, so on a duplicate-key
    violation here, roll back and re-fetch: the other, winning, concurrent
    request already created the row we wanted, so use it instead of
    crashing. Returns (user, is_new_user).
    """
    try:
        return user_data_access.create_user(user_data), True
    except IntegrityError:
        user_data_access.db.session.rollback()
        existing = user_data_access.find_user_by_email(email)
        if existing is None:
            # We failed to insert because the row exists, but can't find it
            # even right after rolling back - genuinely unexpected, don't
            # paper over it.
            raise
        logger.info(
            f"[StatelessOAuth] Concurrent create_user race for {email} - "
            f"another request created it first, using that row"
        )
        return existing, False


#: Query keys that carry credentials. Stripped from any redirect URL before the
#: library appends its own, so a crafted redirect_uri can't smuggle values in.
URL_CREDENTIAL_KEYS = ('access_token', 'refresh_token', 'oauth_code', 'error')

# Error codes delivered to the frontend as ``?error=<code>``. All OAuth codes
# share the ``oauth_`` prefix (apps such as ShuffleTurn key off it).
ERROR_PROVIDER_NOT_CONFIGURED = 'oauth_provider_not_configured'
ERROR_STATE_INVALID = 'oauth_state_invalid'
ERROR_CANCELLED = 'oauth_cancelled'
ERROR_FAILED = 'oauth_failed'
ERROR_EMAIL_UNVERIFIED = 'oauth_email_unverified'
ERROR_ACCOUNT_DEACTIVATED = 'oauth_account_deactivated'

# Personal Microsoft accounts (outlook.com, hotmail.com, ...) all sign in
# through this fixed tenant; Microsoft verifies their email addresses itself.
_MICROSOFT_CONSUMER_TENANT_ID = '9188040d-6c67-4c5b-b112-36a304b66dad'

_HTTP_TIMEOUT_SECONDS = 10


class OAuthCallbackError(Exception):
    """A callback failure with a frontend-safe error code."""

    def __init__(self, code, message=None):
        super().__init__(message or code)
        self.code = code


def _resolve_redirect_uri(requested_uri, default_uri):
    """
    CWE-601 (open redirect) guard for the caller-supplied ``redirect_uri`` on
    /login/google and /login/microsoft. Signing it into the OAuth state stops
    tampering in transit, but not an attacker choosing a malicious value up
    front (a phished ``?redirect_uri=https://evil.example``), and OAuth can
    put tokens in that URL.

    Since 0.3.0 this is always enforced through the shared allowlist
    (``AUTHSVC_ALLOWED_REDIRECT_ORIGINS`` + ``AUTHSVC_ALLOWED_REDIRECT_URLS`` +
    the post-login/frontend URL origin, see utils/redirect.py). Before it was
    warn-only when AUTHSVC_ALLOWED_REDIRECT_ORIGINS was unset. A rejected value
    falls back to ``default_uri`` (server configuration).
    """
    return resolve_redirect_url(requested_uri, default_uri)


def is_api_request():
    """
    True for fetch/XHR style requests, False for top-level browser navigations
    (a full-page redirect or a popup window). Used to decide between a JSON
    error and a redirect back to the frontend.
    """
    if request.headers.get('X-Requested-With', '').lower() == 'xmlhttprequest':
        return True
    fetch_mode = request.headers.get('Sec-Fetch-Mode')
    if fetch_mode:
        return fetch_mode.lower() != 'navigate'
    best = request.accept_mimetypes.best_match(['application/json', 'text/html'])
    return best != 'text/html'


def build_error_redirect(url, code):
    """302 to ``url`` with ``?error=<code>`` appended (existing query preserved)."""
    response = make_response('', 302)
    response.headers['Location'] = append_query_params(
        url, {'error': code}, drop_keys=URL_CREDENTIAL_KEYS)
    return response


def _get_callback_uri(blueprint_name, endpoint_name):
    """
    Generate OAuth callback URI with proper HTTPS scheme detection.

    Handles production environments behind proxies (Heroku, AWS, etc.) that terminate SSL.
    Respects X-Forwarded-Proto header to determine if request came via HTTPS.
    """
    forwarded_proto = request.headers.get('X-Forwarded-Proto', 'http')
    is_secure = forwarded_proto == 'https' or request.is_secure

    return url_for(
        f'{blueprint_name}.{endpoint_name}',
        _external=True,
        _scheme='https' if is_secure else 'http'
    )


def _fire_hook(hook_name, *args, **kwargs):
    try:
        authsvc = current_app.extensions.get('authsvc')
        hooks = getattr(authsvc, 'hooks', None)
        if hooks and hooks.has_hooks(hook_name):
            return hooks.fire(hook_name, *args, **kwargs)
    except Exception as exc:
        logger.warning(f"{hook_name} hook failed (non-fatal): {exc}")
    return kwargs.get('default_return')


class OAuthManager:
    _PROVIDER_ENDPOINTS = {
        'google': ('login_google_authsvc', 'google_callback_authsvc'),
        'microsoft': ('login_microsoft_authsvc', 'microsoft_callback_authsvc'),
    }

    def __init__(self, user_data_access: UserDataAccess,
                 blueprint_name='authsvc',
                 post_login_redirect_url='http://localhost:3000'):
        """
        Initialize OAuth manager with dynamic configuration.

        Args:
            user_data_access: User data access layer
            blueprint_name: Dynamic blueprint name for url_for() (e.g., 'authsvc_whogoesnext')
            post_login_redirect_url: Default frontend URL for OAuth redirects
        """
        self.user_data_access = user_data_access
        self.blueprint_name = blueprint_name
        self.post_login_redirect_url = post_login_redirect_url
        self.stateless_handler = StatelessOAuthStateHandler()
        logger.info(f"OAuthManager initialized with blueprint: {blueprint_name}, redirect: {post_login_redirect_url}")

    _microsoft_jwks_client = None

    def _verify_microsoft_id_token(self, id_token):
        """
        Verify a Microsoft-issued ID token's signature against Microsoft's
        published JWKS, and check standard OIDC claims. Raises ValueError
        on any failure.

        Issuer is validated by prefix/suffix rather than exact match: the
        token exchange uses the multi-tenant 'common' endpoint, so the real
        `iss` claim contains whichever tenant actually authenticated
        (https://login.microsoftonline.com/{tenant-guid}/v2.0). Audience is
        what pins the token to this app.
        """
        import jwt as pyjwt

        if not id_token:
            raise ValueError("No id_token in Microsoft token response")

        if OAuthManager._microsoft_jwks_client is None:
            OAuthManager._microsoft_jwks_client = pyjwt.PyJWKClient(
                'https://login.microsoftonline.com/common/discovery/v2.0/keys'
            )

        client_id, _ = get_provider_credentials(current_app, 'microsoft')
        signing_key = OAuthManager._microsoft_jwks_client.get_signing_key_from_jwt(id_token)
        claims = pyjwt.decode(
            id_token,
            signing_key.key,
            algorithms=['RS256'],
            audience=client_id,
        )

        issuer = claims.get('iss', '')
        if not (issuer.startswith('https://login.microsoftonline.com/') and issuer.endswith('/v2.0')):
            raise ValueError(f"Unexpected Microsoft id_token issuer: {issuer!r}")

        return claims

    # ------------------------------------------------------------------
    # Login (redirect to the provider)
    # ------------------------------------------------------------------

    def _default_redirect(self):
        return self.post_login_redirect_url

    def _login_error_response(self, frontend_redirect_uri, code, status, message):
        if is_api_request() or not frontend_redirect_uri:
            return jsonify({'error': code, 'message': message}), status
        return build_error_redirect(frontend_redirect_uri, code)

    def _login(self, provider):
        frontend_redirect_uri = _resolve_redirect_uri(
            request.args.get('redirect_uri'), self._default_redirect())

        client = None
        if is_provider_configured(current_app, provider):
            try:
                client = oauth_clients.create_client(provider)
            except Exception as exc:
                logger.warning(f"[StatelessOAuth] Could not create {provider} client: {exc}")
        if client is None:
            logger.info(f"[StatelessOAuth] {provider} login requested but provider is not configured")
            return self._login_error_response(
                frontend_redirect_uri, ERROR_PROVIDER_NOT_CONFIGURED, 503,
                'This sign-in provider is currently unavailable.')

        try:
            _, callback_endpoint = self._PROVIDER_ENDPOINTS[provider]
            backend_callback_uri = _get_callback_uri(self.blueprint_name, callback_endpoint)

            # Every query param except redirect_uri is passed through the
            # OAuth round trip (promo codes, referral ids, ...).
            custom_data = {
                key: value
                for key, value in request.args.items()
                if key != 'redirect_uri'
            }

            state = self.stateless_handler.save_state(
                frontend_redirect_uri,
                custom_data=custom_data if custom_data else None
            )

            logger.info(f"[StatelessOAuth] {provider} login initiated, callback={backend_callback_uri}")
            return client.authorize_redirect(redirect_uri=backend_callback_uri, state=state)
        except Exception as exc:
            logger.error(f"Error in {provider}_login: {exc}")
            return self._login_error_response(
                frontend_redirect_uri, ERROR_FAILED, 500,
                'Could not start sign-in. Please try again.')

    def google_login(self):
        return self._login('google')

    def microsoft_login(self):
        return self._login('microsoft')

    # ------------------------------------------------------------------
    # Callback (provider redirects back here)
    # ------------------------------------------------------------------

    def _callback(self, provider, fetch_identity):
        """
        Shared callback flow. Returns ``(user_dict, redirect_uri)`` on success
        or ``({'error': code, 'redirect_uri': url}, 500)`` on failure, where
        ``url`` is always a safe frontend URL to send the error to.
        """
        redirect_uri = self._default_redirect()
        try:
            state = request.args.get('state')
            state_data = None
            if state:
                try:
                    state_data = self.stateless_handler.get_state_data(state)
                except ValueError as exc:
                    logger.info(f"[StatelessOAuth] {provider} callback with bad state: {exc}")
            if state_data:
                # Re-validate: states signed before an allowlist change (or by
                # a pre-0.3.0 deployment that didn't enforce it) must not be
                # trusted blindly.
                redirect_uri = _resolve_redirect_uri(
                    state_data.get('redirect_uri'), self._default_redirect())

            if not is_provider_configured(current_app, provider):
                raise OAuthCallbackError(ERROR_PROVIDER_NOT_CONFIGURED)
            if not state_data:
                raise OAuthCallbackError(ERROR_STATE_INVALID)

            provider_error = request.args.get('error')
            if provider_error:
                raise OAuthCallbackError(
                    ERROR_CANCELLED if provider_error == 'access_denied' else ERROR_FAILED,
                    f"provider returned error={provider_error!r}")

            code = request.args.get('code')
            if not code:
                raise OAuthCallbackError(ERROR_FAILED, "No authorization code in callback")

            custom_data = state_data.get('custom_data', {})
            email, new_user_data = fetch_identity(code)

            create_attempted = {"value": False}

            def _lookup_or_create():
                user = self.user_data_access.find_user_by_email(email)
                if user is not None:
                    if create_attempted["value"]:
                        # The previous attempt's create_user() may have
                        # committed before an OperationalError fired on/after
                        # that same commit (a lost acknowledgement, not a lost
                        # write): this find now sees that row and reports it as
                        # pre-existing. Logged because apps' welcome-email or
                        # promo grants depend on is_new_user being correct.
                        logger.warning(
                            f"[StatelessOAuth] {email} found after a prior "
                            f"create attempt failed with a transient DB error in this same "
                            f"request - likely a lost commit acknowledgement. Reporting "
                            f"is_new_user=False; this user may not get their welcome email "
                            f"or promo trial grant."
                        )
                    return user, False
                create_attempted["value"] = True
                return _find_or_create_oauth_user(
                    self.user_data_access, email, new_user_data
                )

            user, is_new_user = _call_with_db_retry(_lookup_or_create, self.user_data_access)

            if not user.get('is_active', True):
                raise OAuthCallbackError(ERROR_ACCOUNT_DEACTIVATED,
                                         f"deactivated account {user.get('id')} tried OAuth login")

            # Store OAuth identity in Flask g UNCONDITIONALLY (not only when
            # custom_data is present) so apps' after_request hooks (welcome
            # email, signup analytics, promo grants) see every OAuth login.
            g.oauth_user_email = email
            g.oauth_custom_data = custom_data
            g.oauth_is_new_user = is_new_user
            if custom_data:
                logger.info(f"[StatelessOAuth] Stored custom data for {'new' if is_new_user else 'existing'} user {email}: {list(custom_data.keys())}")

            # on_oauth_login fires for RETURNING users only, so a first OAuth
            # sign-in isn't counted as both a signup and a login. It is a
            # transform hook: returning a dict replaces the user dict.
            if not is_new_user:
                modified = _fire_hook('on_oauth_login', user, provider, default_return=user)
                if isinstance(modified, dict):
                    user = modified

            logger.info(f"[StatelessOAuth] OAuth successful for user: {email}")
            return user, redirect_uri
        except Exception as exc:
            # Roll back whatever this request's session was mid-transaction on
            # (e.g. a failed flush) so the poisoned session can't leak into
            # later work. Safe when nothing is pending.
            try:
                self.user_data_access.db.session.rollback()
            except Exception:
                pass
            code = exc.code if isinstance(exc, OAuthCallbackError) else ERROR_FAILED
            if isinstance(exc, OAuthCallbackError):
                logger.warning(f"[StatelessOAuth] {provider} callback failed: {code} ({exc})")
            else:
                logger.exception(f"Error in {provider}_callback: {exc}")
            return {'error': code, 'redirect_uri': redirect_uri}, 500

    def _fetch_google_identity(self, code):
        client_id, client_secret = get_provider_credentials(current_app, 'google')
        token_response = requests.post('https://oauth2.googleapis.com/token', data={
            'code': code,
            'client_id': client_id,
            'client_secret': client_secret,
            'redirect_uri': _get_callback_uri(self.blueprint_name, 'google_callback_authsvc'),
            'grant_type': 'authorization_code'
        }, timeout=_HTTP_TIMEOUT_SECONDS)
        if token_response.status_code != 200:
            raise ValueError(f"Token exchange failed: HTTP {token_response.status_code} {token_response.text[:300]}")

        access_token = token_response.json().get('access_token')
        userinfo_response = requests.get(
            'https://www.googleapis.com/oauth2/v2/userinfo',
            headers={'Authorization': f'Bearer {access_token}'},
            timeout=_HTTP_TIMEOUT_SECONDS,
        )
        if userinfo_response.status_code != 200:
            raise ValueError(f"Failed to fetch user info: HTTP {userinfo_response.status_code}")

        user_info = userinfo_response.json()
        email = user_info.get('email')
        if not email:
            raise ValueError("Google user info has no email")
        if user_info.get('verified_email') is False:
            raise OAuthCallbackError(ERROR_EMAIL_UNVERIFIED, "Google reports the email as unverified")

        return email, {
            'email': email,
            'provider': 'google',
            'role_id': 2,
            'first_name': user_info.get('given_name', ''),
            'last_name': user_info.get('family_name', ''),
            'is_verified': True
        }

    def _fetch_microsoft_identity(self, code):
        client_id, client_secret = get_provider_credentials(current_app, 'microsoft')
        token_response = requests.post('https://login.microsoftonline.com/common/oauth2/v2.0/token', data={
            'code': code,
            'client_id': client_id,
            'client_secret': client_secret,
            'redirect_uri': _get_callback_uri(self.blueprint_name, 'microsoft_callback_authsvc'),
            'grant_type': 'authorization_code'
        }, timeout=_HTTP_TIMEOUT_SECONDS)
        if token_response.status_code != 200:
            raise ValueError(f"Token exchange failed: HTTP {token_response.status_code} {token_response.text[:300]}")

        # Signature (JWKS) + audience verified, not just decoded.
        claims = self._verify_microsoft_id_token(token_response.json().get('id_token'))
        email = claims.get('email')
        if not email:
            raise ValueError("Microsoft id_token has no email claim")

        # The `email` claim on work/school (Entra ID) accounts is set by the
        # tenant admin and is NOT verified by Microsoft ("nOAuth"): trusting it
        # to link to an existing account by email is an account takeover.
        # Accept it only for personal Microsoft accounts (Microsoft-verified),
        # when the tenant asserts domain ownership (xms_edov optional claim),
        # or when the app explicitly opts in.
        trusted = (
            claims.get('tid') == _MICROSOFT_CONSUMER_TENANT_ID
            or claims.get('xms_edov') in (True, 'true', '1', 1)
            or current_app.config.get('AUTHSVC_MICROSOFT_TRUST_UNVERIFIED_EMAIL', False)
        )
        if not trusted:
            raise OAuthCallbackError(
                ERROR_EMAIL_UNVERIFIED,
                "Microsoft work/school account email is not domain-verified (no xms_edov)")

        return email, {
            'email': email,
            'provider': 'microsoft',
            'role_id': 2,
        }

    def google_callback(self):
        return self._callback('google', self._fetch_google_identity)

    def microsoft_callback(self):
        return self._callback('microsoft', self._fetch_microsoft_identity)
