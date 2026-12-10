"""
flask_headless_auth.managers.token_manager
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Token generation, delivery, refresh, and blacklisting.

IMPORTANT – This is the **choke point** for every authenticated action:
login, signup, OAuth callback, MFA verify, and token refresh all flow
through here.  Audit logging and session tracking are wired in
transparently so the backend developer gets Supabase-level audit
coverage with zero configuration.
"""

from flask_jwt_extended import (
    create_access_token, create_refresh_token, get_jwt, set_access_cookies,
    set_refresh_cookies, unset_jwt_cookies, verify_jwt_in_request, decode_token
)
from flask import jsonify, make_response, request, current_app
from datetime import datetime
import time
import logging
from flask_headless_auth.interfaces import UserDataAccess
from flask_headless_auth.utils.request import is_browser_request as _is_browser_request
from flask_headless_auth.utils.redirect import append_query_params, set_fragment_params

logger = logging.getLogger(__name__)

#: Query/fragment keys that carry credentials or results; stripped from
#: redirect URLs before the library appends its own values.
URL_CREDENTIAL_KEYS = ('access_token', 'refresh_token', 'oauth_code', 'error',
                       'mfa_required', 'mfa_ticket')

#: Claims the custom_access_token hook may not change (identity, session
#: binding and JWT structure). Attempts are logged and ignored.
RESERVED_CLAIMS = frozenset({
    'id', 'role', 'session_id', 'type', 'jti', 'sub', 'exp', 'iat', 'nbf',
    'fresh', 'csrf', 'iss', 'aud',
})

#: Error code for a failed token mint during an OAuth callback. Shares the
#: oauth_ prefix with every other OAuth error since 0.3.0 (was
#: 'token_generation_failed').
ERROR_TOKEN_GENERATION_FAILED = 'oauth_token_generation_failed'

OAUTH_TOKEN_TRANSPORTS = ('query', 'fragment', 'code')


def get_oauth_token_transport(config):
    """Validated AUTHSVC_OAUTH_TOKEN_TRANSPORT ('query' when unset)."""
    value = (config.get('AUTHSVC_OAUTH_TOKEN_TRANSPORT') or 'query')
    value = str(value).strip().lower()
    if value not in OAUTH_TOKEN_TRANSPORTS:
        raise ValueError(
            f"AUTHSVC_OAUTH_TOKEN_TRANSPORT must be one of {OAUTH_TOKEN_TRANSPORTS}, got {value!r}")
    return value


def _get_audit_manager():
    """Safely get the AuditManager (returns None if audit is disabled)."""
    try:
        authsvc = current_app.extensions.get('authsvc')
        if authsvc and hasattr(authsvc, 'audit_manager'):
            return authsvc.audit_manager
    except Exception:
        pass
    return None


def _get_hooks_manager():
    """Safely get the HooksManager (returns None if not initialised)."""
    try:
        authsvc = current_app.extensions.get('authsvc')
        if authsvc and hasattr(authsvc, 'hooks'):
            return authsvc.hooks
    except Exception:
        pass
    return None


def _rollback_quietly(owner):
    """Roll back ``owner.db.session`` so a failed write can't poison later ones."""
    try:
        owner.db.session.rollback()
    except Exception:
        pass


class TokenManager:
    # Shared with core.py's check_if_token_blacklisted (the JWT
    # token_in_blocklist_loader); both MUST use this exact key format.
    BLACKLIST_CACHE_KEY = 'jwt_blacklist:{jti}'

    def __init__(self, user_data_access: UserDataAccess = None, cache=None):
        self.user_data_access = user_data_access
        self.cache = cache  # Optional (Flask-Caching-style); can be None

    # ------------------------------------------------------------------
    # Core token generation (session + audit baked in)
    # ------------------------------------------------------------------

    def generate_token_authsvc(self, user, additional_claims=None,
                               audit_action=None, reuse_session_id=None):
        """
        Generate access + refresh tokens for a user.

        Automatically:
        1. Creates a session row in authsvc_user_sessions (unless reuse_session_id is provided)
        2. Logs the auth event in authsvc_audit_log_entries
        3. Embeds session_id in JWT claims (for session tracking)
        4. Enforces single-session policy if configured

        Args:
            user: User dict with id, email, role_id, etc.
            additional_claims: Extra JWT claims dict
            audit_action: Override audit action string (auto-detected if None)
            reuse_session_id: If provided, reuse existing session instead of creating new one (for token refresh)
        """
        logger.debug(f"Generating token for user ID: {user.get('id')}")
        identity = user['email']

        role_id = user.get('role_id')
        role_name = None
        permissions = []

        # Resolve role name and permissions from database if RBAC is enabled
        if role_id and current_app.config.get('AUTHSVC_ENABLE_RBAC', True):
            try:
                authsvc = current_app.extensions.get('authsvc')
                if authsvc and authsvc.role_model:
                    role = authsvc.role_model.query.get(role_id)
                    if role:
                        role_name = role.name
                        permissions = [p.name for p in role.permissions]
            except Exception as e:
                logger.warning(f"Could not resolve role details for JWT: {e}")

        # ------- Session creation or reuse -------
        session_id = None
        placeholder_jti = None
        audit_mgr = _get_audit_manager()
        
        if reuse_session_id:
            # Token refresh: reuse existing session
            session_id = reuse_session_id
        elif audit_mgr:
            # New login: create a new session
            import uuid
            placeholder_jti = str(uuid.uuid4())
            session_id = audit_mgr.create_session(
                user_id=user['id'],
                jti=placeholder_jti,
                tenant_id=user.get('tenant_id'),
            )

        # ------- Build JWT claims -------
        claims = {
            'id': user['id'],
            'role': role_id,
            'role_name': role_name,
            'permissions': permissions,
            'first_name': user.get('first_name', ''),
            'last_name': user.get('last_name', ''),
            'email': user['email'],
            'session_id': session_id,  # Track which session this token belongs to
        }
        if additional_claims:
            claims.update(additional_claims)

        # ------- custom_access_token hook (Supabase parity) -------
        # Allows the app to inject custom claims (tenant_id, org, etc.).
        # Reserved claims (identity, session binding, JWT structure) are
        # restored afterwards: a hook that rewrote 'id' or 'session_id' could
        # otherwise mint a token for another user or an unrevokable session.
        hooks = _get_hooks_manager()
        if hooks and hooks.has_hooks('custom_access_token'):
            protected = {k: claims[k] for k in RESERVED_CLAIMS if k in claims}
            try:
                working = dict(claims)  # hooks may mutate in place and return None
                modified = hooks.fire('custom_access_token', user, working,
                                      default_return=working)
                if isinstance(modified, dict):
                    tampered = sorted(
                        k for k in RESERVED_CLAIMS
                        if k in modified and (k not in protected or modified[k] != protected[k]))
                    if tampered:
                        logger.warning(
                            f'custom_access_token hook tried to set reserved claims {tampered}; ignored')
                    claims = {k: v for k, v in modified.items() if k not in RESERVED_CLAIMS}
                    claims.update(protected)
            except Exception as exc:
                logger.warning(f'custom_access_token hook failed: {exc}')

        access_token = create_access_token(identity=identity,
                                           additional_claims=claims)
        refresh_token = create_refresh_token(identity=identity,
                                             additional_claims=claims)

        # ------- Update session with real JTI from JWT (FIX for JTI mismatch) -------
        if audit_mgr:
            try:
                # Decode the refresh token to get the real JTI generated by flask-jwt-extended
                decoded_refresh = decode_token(refresh_token)
                real_jti = decoded_refresh.get('jti')
                if real_jti and real_jti != placeholder_jti:
                    # Find session record: by placeholder_jti (new login) or by
                    # session_id (token re-issuance where placeholder_jti is None)
                    session_record = None
                    if placeholder_jti is not None:
                        session_record = audit_mgr.UserSession.query.filter_by(
                            jti=placeholder_jti, revoked=False).first()
                    elif reuse_session_id:
                        session_record = audit_mgr.UserSession.query.filter_by(
                            session_id=reuse_session_id, revoked=False).first()
                    if session_record:
                        old_jti = session_record.jti
                        session_record.jti = real_jti
                        audit_mgr.db.session.commit()
                        logger.debug(f'Updated session JTI from {old_jti} to {real_jti}')
            except Exception as exc:
                _rollback_quietly(audit_mgr)
                logger.warning(f'Failed to update session JTI: {exc}')

        # ------- Audit log (automatic) -------
        if audit_mgr:
            action = audit_action or 'user.login'
            audit_mgr.log_event(
                action=action,
                user_id=user['id'],
                session_id=session_id,
                metadata={
                    'provider': user.get('provider', 'local'),
                    'role': role_name,
                },
            )
            # Enforce single-session policy if configured
            # Use real JTI if available, fallback to placeholder
            try:
                decoded_refresh = decode_token(refresh_token)
                final_jti = decoded_refresh.get('jti', placeholder_jti)
            except Exception:
                final_jti = placeholder_jti
            audit_mgr.enforce_single_session(user['id'], final_jti)

        tokens = {'access_token': access_token, 'refresh_token': refresh_token}
        tokens.update(self._expiry_metadata(access_token))
        return tokens

    @staticmethod
    def _expiry_metadata(access_token):
        """``expires_in`` (seconds) and ``access_token_expires_at`` (unix
        seconds) for the access token; both None if it never expires.

        Part of every token response since 0.3.0, in every delivery mode, so
        a cookies_only client (which can't read its HttpOnly token) can still
        schedule a proactive refresh.
        """
        try:
            exp = decode_token(access_token, allow_expired=True).get('exp')
        except Exception:
            exp = None
        if not exp:
            return {'expires_in': None, 'access_token_expires_at': None}
        exp = int(exp)
        return {'expires_in': max(0, exp - int(time.time())), 'access_token_expires_at': exp}

    @staticmethod
    def _with_expiry(response_data, tokens):
        response_data['expires_in'] = tokens.get('expires_in')
        response_data['access_token_expires_at'] = tokens.get('access_token_expires_at')
        return response_data

    # ------------------------------------------------------------------
    # Token delivery modes
    # ------------------------------------------------------------------

    @staticmethod
    def is_browser_request():
        """Check if request is from a browser (vs API client like Postman)."""
        return _is_browser_request()

    def generate_token_and_set_cookies(self, user, audit_action=None):
        """
        Configurable token delivery with secure defaults.

        Three modes (configured via AUTHSVC_TOKEN_DELIVERY):
        1. 'cookies_only' (DEFAULT - Most Secure)
        2. 'body_only' (For APIs)
        3. 'dual' (Flexible - Backwards Compatible)
        """
        tokens = self.generate_token_authsvc(user, audit_action=audit_action)
        is_browser = self.is_browser_request()

        delivery_mode = current_app.config.get('AUTHSVC_TOKEN_DELIVERY', 'cookies_only')

        if delivery_mode == 'cookies_only':
            response_data = {
                'msg': 'Login successful',
                'user': {
                    'id': user['id'],
                    'email': user['email'],
                    'role': user.get('role_id', 2)
                }
            }
            response = make_response(jsonify(self._with_expiry(response_data, tokens)))
            if is_browser:
                set_access_cookies(response, tokens['access_token'])
                set_refresh_cookies(response, tokens['refresh_token'])
            else:
                response_data['access_token'] = tokens['access_token']
                response_data['refresh_token'] = tokens['refresh_token']
                response = make_response(jsonify(self._with_expiry(response_data, tokens)))

        elif delivery_mode == 'body_only':
            response_data = {
                'msg': 'Login successful',
                'access_token': tokens['access_token'],
                'refresh_token': tokens['refresh_token']
            }
            response = make_response(jsonify(self._with_expiry(response_data, tokens)))

        elif delivery_mode == 'dual':
            response_data = {
                'msg': 'Login successful',
                'access_token': tokens['access_token'],
                'refresh_token': tokens['refresh_token']
            }
            response = make_response(jsonify(self._with_expiry(response_data, tokens)))
            if is_browser:
                set_access_cookies(response, tokens['access_token'])
                set_refresh_cookies(response, tokens['refresh_token'])

        else:
            logger.error(f"Invalid AUTHSVC_TOKEN_DELIVERY mode: {delivery_mode}. Using 'cookies_only'")
            response_data = {
                'msg': 'Login successful',
                'user': {'id': user['id'], 'email': user['email']}
            }
            response = make_response(jsonify(self._with_expiry(response_data, tokens)))
            if is_browser:
                set_access_cookies(response, tokens['access_token'])
                set_refresh_cookies(response, tokens['refresh_token'])

        return response

    def refresh_token_and_set_cookies(self, user):
        """
        Refresh tokens. Automatically:
        - Checks inactivity timeout (revokes session if idle too long)
        - Updates session last_activity
        - Logs token.refresh audit event
        """
        # Touch the current session -- returns False if the session was
        # revoked due to inactivity timeout. session_id (read here, before
        # the call, instead of further down) is passed through as a
        # fallback lookup key: it's stable across jti rotation, unlike jti
        # itself, so when a CONCURRENT refresh has already rotated this
        # session's jti (two tabs waking together, a slow request racing a
        # retry), the raw jti lookup misses but the session_id lookup still
        # finds the row - meaning the session is genuinely still alive, just
        # already rotated by the other request, not actually idle-timed-out.
        # Without this, that race was indistinguishable from real inactivity
        # here, producing a hard "session expired due to inactivity" logout
        # (that then unsets cookies, including whatever the winning request
        # had just set) for something that had nothing to do with inactivity.
        # Confirmed via direct reproduction of both the serialized and
        # interleaved versions of this race.
        audit_mgr = _get_audit_manager()
        old_session_id = None
        old_jti = None
        try:
            old_claims = get_jwt()
        except Exception:
            old_claims = {}

        # --- before_token_refresh hook (blocking) ---
        hooks = _get_hooks_manager()
        if hooks and hooks.has_hooks('before_token_refresh'):
            try:
                hooks.fire('before_token_refresh', user, old_claims)
            except ValueError as exc:
                return make_response(jsonify({'error': str(exc)}), 401)

        if audit_mgr:
            try:
                claims = old_claims
                old_jti = claims.get('jti')
                old_session_id = claims.get('session_id')
                if old_jti:
                    session_alive = audit_mgr.touch_session(
                        old_jti, session_id=old_session_id, issued_at=claims.get('iat'),
                        user_id=user.get('id'))
                    if not session_alive:
                        # Session expired due to inactivity -- force re-login
                        response = make_response(jsonify({
                            'error': 'Session expired due to inactivity. Please log in again.',
                            'error_code': 'SESSION_INACTIVE',
                        }), 401)
                        unset_jwt_cookies(response)
                        return response
            except Exception:
                pass

        # Generate new tokens while REUSING the existing session (prevents duplicate session creation)
        tokens = self.generate_token_authsvc(
            user, 
            audit_action='token.refresh',
            reuse_session_id=old_session_id
        )
        
        # Update the session's JTI with the new refresh token's JTI
        if audit_mgr and old_session_id:
            try:
                decoded_refresh = decode_token(tokens['refresh_token'])
                new_jti = decoded_refresh.get('jti')
                if new_jti and old_jti:
                    # Update existing session with new JTI
                    session_record = audit_mgr.UserSession.query.filter_by(
                        jti=old_jti, revoked=False).first()
                    if session_record:
                        session_record.jti = new_jti
                        session_record.last_activity = datetime.utcnow()
                        audit_mgr.db.session.commit()
                        logger.debug(f'Updated session {old_session_id} JTI from {old_jti} to {new_jti}')
            except Exception as exc:
                _rollback_quietly(audit_mgr)
                logger.warning(f'Failed to update session JTI on refresh: {exc}')

        if hooks and hooks.has_hooks('after_token_refresh'):
            try:
                hooks.fire('after_token_refresh', user, decode_token(tokens['access_token']))
            except Exception as exc:
                logger.warning(f'after_token_refresh hook failed (non-fatal): {exc}')
        
        is_browser = self.is_browser_request()

        delivery_mode = current_app.config.get('AUTHSVC_TOKEN_DELIVERY', 'cookies_only')

        if delivery_mode == 'cookies_only':
            response_data = {'msg': 'Token refreshed successfully'}
            response = make_response(jsonify(self._with_expiry(response_data, tokens)))
            if is_browser:
                set_access_cookies(response, tokens['access_token'])
                set_refresh_cookies(response, tokens['refresh_token'])
            else:
                response_data['access_token'] = tokens['access_token']
                response_data['refresh_token'] = tokens['refresh_token']
                response = make_response(jsonify(self._with_expiry(response_data, tokens)))

        elif delivery_mode == 'body_only':
            response_data = {
                'msg': 'Token refreshed successfully',
                'access_token': tokens['access_token'],
                'refresh_token': tokens['refresh_token']
            }
            response = make_response(jsonify(self._with_expiry(response_data, tokens)))

        elif delivery_mode == 'dual':
            response_data = {
                'msg': 'Token refreshed successfully',
                'access_token': tokens['access_token'],
                'refresh_token': tokens['refresh_token']
            }
            response = make_response(jsonify(self._with_expiry(response_data, tokens)))
            if is_browser:
                set_access_cookies(response, tokens['access_token'])
                set_refresh_cookies(response, tokens['refresh_token'])

        else:
            response_data = {'msg': 'Token refreshed successfully'}
            response = make_response(jsonify(self._with_expiry(response_data, tokens)))
            if is_browser:
                set_access_cookies(response, tokens['access_token'])
                set_refresh_cookies(response, tokens['refresh_token'])

        return response

    def generate_token_and_redirect(self, user, redirect_uri):
        """
        OAuth callback token delivery.

        ``AUTHSVC_TOKEN_DELIVERY`` decides WHETHER tokens travel in the URL
        (never for cookies_only browser requests, which only get cookies);
        ``AUTHSVC_OAUTH_TOKEN_TRANSPORT`` decides HOW:

        * ``'query'``    ``?access_token=...&refresh_token=...`` (legacy default)
        * ``'fragment'`` ``#access_token=...&refresh_token=...``
        * ``'code'``     ``?oauth_code=<one-time code>``; tokens are only ever
                         issued by ``POST /oauth/exchange``

        Users with ``mfa_enabled`` get NO tokens or cookies here (0.3.0): a
        code is sent through ``send_mfa_code`` and the redirect carries
        ``mfa_required=1&mfa_ticket=...`` (query, or fragment for the
        fragment transport). With the code transport the one-time code is
        issued as usual and ``/oauth/exchange`` answers with the ticket.

        The redirect URL's own path and query (e.g. a frontend ``oauth_nonce``)
        are preserved verbatim. Errors are always ``?error=<code>``.
        """
        original_uri = redirect_uri
        try:
            is_browser = self.is_browser_request()
            delivery_mode = current_app.config.get('AUTHSVC_TOKEN_DELIVERY', 'cookies_only')
            if delivery_mode not in ('cookies_only', 'body_only', 'dual'):
                logger.error(f"Invalid AUTHSVC_TOKEN_DELIVERY mode: {delivery_mode}. Using cookies only")
                url_delivery = False
                set_cookies = is_browser
            else:
                url_delivery = (delivery_mode in ('body_only', 'dual')
                                or (delivery_mode == 'cookies_only' and not is_browser))
                set_cookies = is_browser and delivery_mode in ('cookies_only', 'dual')

            transport = get_oauth_token_transport(current_app.config)

            if url_delivery and transport == 'code':
                # No JWTs (and no session) are created here: the exchange
                # endpoint mints them exactly like a normal login, so the
                # cookies (if any) are set on the exchange response.
                from flask_headless_auth.managers.oauth_code import issue_oauth_code
                location = append_query_params(
                    original_uri, {'oauth_code': issue_oauth_code(user['id'])},
                    drop_keys=URL_CREDENTIAL_KEYS)
                response = make_response('', 302)
                response.headers['Location'] = location
                return response

            if user.get('mfa_enabled'):
                return self._redirect_with_mfa_ticket(user, original_uri, transport)

            tokens = self.generate_token_authsvc(user, audit_action='user.oauth_login')
            location = original_uri
            if url_delivery:
                token_params = {'access_token': tokens['access_token'],
                                'refresh_token': tokens['refresh_token']}
                if transport == 'fragment':
                    location = set_fragment_params(
                        original_uri, token_params, drop_query_keys=URL_CREDENTIAL_KEYS)
                else:
                    location = append_query_params(
                        original_uri, token_params, drop_keys=URL_CREDENTIAL_KEYS)

            response = make_response('', 302)
            response.headers['Location'] = location
            if set_cookies:
                set_access_cookies(response, tokens['access_token'])
                set_refresh_cookies(response, tokens['refresh_token'])
            return response

        except Exception as e:
            logger.error(f"Error in generate_token_and_redirect: {e.__class__.__name__}: {e}")
            error_response = make_response('', 302)
            # Built from the ORIGINAL redirect URL (never a token-bearing one)
            # and appended properly even if it already has a query string.
            error_response.headers['Location'] = append_query_params(
                original_uri, {'error': ERROR_TOKEN_GENERATION_FAILED}, drop_keys=URL_CREDENTIAL_KEYS)
            return error_response

    def _redirect_with_mfa_ticket(self, user, redirect_uri, transport):
        from flask_headless_auth.managers.mfa import start_challenge, MFANotConfigured
        try:
            ticket = start_challenge(self.user_data_access, user)
        except MFANotConfigured:
            logger.error("OAuth login for an MFA user but no send_mfa_code hook is registered")
            location = append_query_params(
                redirect_uri, {'error': 'oauth_mfa_unavailable'}, drop_keys=URL_CREDENTIAL_KEYS)
        else:
            params = {'mfa_required': '1', 'mfa_ticket': ticket}
            if transport == 'fragment':
                location = set_fragment_params(redirect_uri, params, drop_query_keys=URL_CREDENTIAL_KEYS)
            else:
                location = append_query_params(redirect_uri, params, drop_keys=URL_CREDENTIAL_KEYS)
        response = make_response('', 302)
        response.headers['Location'] = location
        return response

    def exchange_oauth_code(self, code):
        """
        ``POST /oauth/exchange``: trade a one-time OAuth code for tokens.

        Burns the code atomically (a second or concurrent exchange fails), then
        issues tokens exactly like a normal login with the same audit action as
        an OAuth login (``user.oauth_login``) and the same delivery rules as
        ``/login`` (cookies for browsers in cookies_only/dual, tokens in the
        JSON body for body_only/dual and for non-browser clients). For an
        ``mfa_enabled`` user it sends a code and answers
        ``{mfa_required: true, mfa_ticket}`` instead (no tokens).
        """
        from flask_headless_auth.managers.oauth_code import redeem_oauth_code, maybe_purge_expired_codes

        invalid = (jsonify({
            'error': 'invalid_or_expired_code',
            'code': 'invalid_or_expired_code',
            'message': 'This sign-in link has expired or was already used. Please sign in again.',
        }), 400)
        if not self.user_data_access:
            return jsonify({'error': 'TokenManager requires user_data_access for this operation'}), 500

        user_id = redeem_oauth_code(code, self.user_data_access, cache=self.cache)
        maybe_purge_expired_codes(self.user_data_access)
        if user_id is None:
            return invalid
        user = self.user_data_access.get_user_by_id(user_id)
        if not user:
            return invalid
        if not user.get('is_active', True):
            return jsonify({
                'error': 'account_deactivated',
                'error_code': 'ACCOUNT_DEACTIVATED',
                'code': 'account_deactivated',
                'message': 'Your account has been deactivated. Contact your administrator.',
            }), 403
        if user.get('mfa_enabled'):
            from flask_headless_auth.managers.mfa import start_challenge, MFANotConfigured
            try:
                ticket = start_challenge(self.user_data_access, user)
            except MFANotConfigured:
                return jsonify({
                    'error': 'MFA delivery not configured. Register a send_mfa_code hook.',
                    'error_code': 'MFA_NOT_CONFIGURED',
                    'code': 'mfa_not_configured',
                    'message': 'Two-factor sign-in is not available right now.',
                }), 501
            return jsonify({
                'message': 'MFA token sent to your registered contact',
                'mfa_required': True,
                'mfa_ticket': ticket,
            }), 200
        return self.generate_token_and_set_cookies(user, audit_action='user.oauth_login')

    # ------------------------------------------------------------------
    # Token blacklisting + session revocation
    # ------------------------------------------------------------------

    def _blacklist_jti(self, jti, exp=None):
        """Blacklist one jti in the DB and (if configured) the cache."""
        if not self.user_data_access.is_token_blacklisted(jti):
            self.user_data_access.blacklist_token(jti)

        # Mirror into cache (Redis, if the app configured one) so the
        # per-request hot-path check in core.py's token_in_blocklist_loader
        # never has to hit the DB for the common case. TTL matches the
        # token's own remaining lifetime, so the entry disappears exactly
        # when it would have stopped mattering anyway.
        if self.cache is not None and exp:
            # time.time(), NOT datetime.utcnow().timestamp(); the latter
            # treats the naive UTC datetime as local time on .timestamp(),
            # silently shifting the result by the server's UTC offset.
            ttl = max(1, int(exp - time.time()))
            try:
                self.cache.set(self.BLACKLIST_CACHE_KEY.format(jti=jti), True, timeout=ttl)
            except Exception as cache_error:
                # Cache is a fast-path optimization; the DB write above
                # already succeeded, so a cache failure must not fail logout.
                logger.warning(f"Failed to cache blacklist entry for jti {jti}: {cache_error}")

    @staticmethod
    def _presented_refresh_claims(access_claims):
        """Decoded refresh token sent with this request (cookie or JSON body),
        if it belongs to the same user as ``access_claims``; else None."""
        name = current_app.config.get('JWT_REFRESH_COOKIE_NAME', 'refresh_token_cookie')
        raw = request.cookies.get(name)
        if not raw:
            body = request.get_json(silent=True)
            if isinstance(body, dict):
                raw = body.get('refresh_token')
        if not isinstance(raw, str) or not raw or len(raw) > 8192:
            return None
        try:
            refresh_claims = decode_token(raw, allow_expired=True)
        except Exception:
            return None
        if refresh_claims.get('type') != 'refresh':
            return None
        identity_key = current_app.config.get('JWT_IDENTITY_CLAIM', 'sub')
        if refresh_claims.get('id') != access_claims.get('id') or \
                refresh_claims.get(identity_key) != access_claims.get(identity_key):
            return None
        return refresh_claims

    def revoke_current_tokens(self):
        """Blacklist the request's access token and, when presented, its
        refresh token. Returns the decoded access claims."""
        verify_jwt_in_request()
        claims = get_jwt()
        if claims.get('jti'):
            self._blacklist_jti(claims['jti'], claims.get('exp'))
        refresh_claims = self._presented_refresh_claims(claims)
        if refresh_claims and refresh_claims.get('jti'):
            self._blacklist_jti(refresh_claims['jti'], refresh_claims.get('exp'))
        return claims

    def blacklist_token_authsvc(self):
        """
        Blacklist the current JWT AND revoke its session.
        Automatically logs the logout event.

        Since 0.3.0 the refresh token sent with the logout request (refresh
        cookie, or ``refresh_token`` in the JSON body) is blacklisted too, so
        logout ends the session even when session tracking is unavailable
        (AUTHSVC_ENABLE_AUDIT=False), where it used to stay refreshable for
        its full 30 days.
        """
        try:
            verify_jwt_in_request()
            claims = get_jwt()
            jti = claims.get('jti')
            user_id = claims.get('id')
            session_id = claims.get('session_id')

            if not jti:
                return jsonify({'error': 'JWT ID not found in token.'}), 400

            if not self.user_data_access:
                return jsonify({'error': 'TokenManager requires user_data_access for this operation'}), 500

            hooks = _get_hooks_manager()
            if hooks and hooks.has_hooks('before_logout'):
                # Non-blocking by design (HooksManager swallows errors):
                # a hook can't veto a logout.
                hooks.fire('before_logout', user_id, claims)

            refresh_claims = self._presented_refresh_claims(claims)
            if refresh_claims and refresh_claims.get('jti'):
                self._blacklist_jti(refresh_claims['jti'], refresh_claims.get('exp'))

            if self.user_data_access.is_token_blacklisted(jti):
                return jsonify({'msg': 'Token is already blacklisted.'}), 200

            self._blacklist_jti(jti, claims.get('exp'))

            # Revoke the session + audit log
            audit_mgr = _get_audit_manager()
            if audit_mgr:
                audit_mgr.revoke_session_by_jti(jti, reason='user_logout', session_id=session_id)
                audit_mgr.log_event(
                    action='user.logout',
                    user_id=user_id,
                    session_id=session_id,
                )

            if hooks and hooks.has_hooks('after_logout'):
                hooks.fire('after_logout', user_id)

            return jsonify({'msg': 'Token successfully blacklisted.'}), 200

        except Exception as e:
            if self.user_data_access:
                _rollback_quietly(self.user_data_access)
            logger.error(f"Error blacklisting token: {e}")
            return jsonify({'error': 'Error blacklisting token'}), 500

    def verify_mfa_authsvc(self, user, token):
        if not self.user_data_access:
            raise RuntimeError('TokenManager requires user_data_access for MFA verification')
        return self.user_data_access.verify_mfa_token(user['id'], token)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _append_tokens_to_url(self, redirect_uri, tokens):
        """Legacy helper ('query' transport). Kept for API compatibility."""
        return append_query_params(
            redirect_uri,
            {'access_token': tokens['access_token'], 'refresh_token': tokens['refresh_token']},
            drop_keys=URL_CREDENTIAL_KEYS)
