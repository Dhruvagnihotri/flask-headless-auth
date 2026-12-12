"""
flask_headless_auth.core
~~~~~~~~~~~~~~~~~~

Main AuthSvc extension class.
"""

from flask import Flask
from typing import Optional
import logging

logger = logging.getLogger(__name__)

_warned_query_transport = False

# Flask-Caching backends that live inside one process (or nowhere).
_PER_PROCESS_CACHE_BACKENDS = frozenset({'SimpleCache', 'NullCache', 'UWSGICache'})


def _cache_is_shared(cache):
    """True when ``cache`` is visible to every worker process."""
    backend = getattr(cache, 'cache', cache)
    return type(backend).__name__ not in _PER_PROCESS_CACHE_BACKENDS


class AuthSvc:
    """
    Main Flask-AuthSvc extension.
    
    Usage:
        app = Flask(__name__)
        auth = AuthSvc(app)
        
    Or with app factory:
        auth = AuthSvc()
        auth.init_app(app)
    """
    
    def __init__(self, app: Optional[Flask] = None, 
                 user_model=None, role_model=None, permission_model=None,
                 blacklisted_token_model=None, mfa_token_model=None,
                 password_reset_token_model=None, user_activity_log_model=None,
                 oauth_token_model=None,
                 # New audit models
                 audit_log_model=None, user_session_model=None, activity_log_model=None,
                 post_login_redirect_url=None,
                 url_prefix: Optional[str] = None,
                 blueprint_name: Optional[str] = None,
                 cache_key_prefix: Optional[str] = None,
                 user_repository=None,
                 **kwargs):
        """
        Initialize the extension.
        
        Args:
            app: Flask application instance (optional)
            user_model: Custom User model class (optional, uses default if not provided)
            role_model: Custom Role model class (optional, uses default if not provided)
            permission_model: Custom Permission model class (optional, uses default if not provided)
            blacklisted_token_model: Custom BlacklistedToken model (optional)
            mfa_token_model: Custom MFAToken model (optional)
            password_reset_token_model: Custom PasswordResetToken model (optional)
            user_activity_log_model: Custom UserActivityLog model (optional)
            oauth_token_model: Custom OAuthToken model (optional)
            post_login_redirect_url: Default frontend URL for OAuth redirects (optional)
            url_prefix: URL prefix for routes (default: from config or '/api/auth')
            blueprint_name: Unique blueprint name (default: auto-generated from user table)
            cache_key_prefix: Prefix for cache keys (default: 'user_'). 
                              Use app-specific prefix in monorepo: 'brakit_user_', 'pdfwhiz_user_'
            user_repository: Optional custom user data-access object (an
                              implementation of
                              ``flask_headless_auth.interfaces.UserDataAccess``).
                              Default: ``SQLAlchemyUserRepository`` over the
                              configured models.
            **kwargs: Additional configuration options
        """
        self.app = None
        self.db = None
        self.jwt = None
        self.cache = None
        self.limiter = None
        
        # Auth lifecycle hooks (Supabase Auth Hooks parity)
        from flask_headless_auth.managers.hooks_manager import HooksManager
        self.hooks = HooksManager()
        
        # Store model classes (will be set to defaults if None)
        self.user_model = user_model
        self.role_model = role_model
        self.permission_model = permission_model
        self.blacklisted_token_model = blacklisted_token_model
        self.mfa_token_model = mfa_token_model
        self.password_reset_token_model = password_reset_token_model
        self.user_activity_log_model = user_activity_log_model
        self.oauth_token_model = oauth_token_model
        
        # Audit models (new for enterprise features)
        self.audit_log_model = audit_log_model
        self.user_session_model = user_session_model
        self.activity_log_model = activity_log_model
        
        # Store OAuth configuration
        self.post_login_redirect_url = post_login_redirect_url
        
        # Store URL prefix and blueprint name (instance-level, not config-dependent)
        self.url_prefix = url_prefix
        self.blueprint_name = blueprint_name
        
        # Cache key prefix for monorepo support (avoids key collision between apps)
        self.cache_key_prefix = cache_key_prefix or "user_"

        # Data access (injectable; the default is built in _init_routes)
        self.user_repository = user_repository
        self._custom_repository = user_repository is not None

        # OAuth providers registered by the app (see register_oauth_provider)
        self.oauth_providers = {}
        
        if app is not None:
            self.init_app(app, **kwargs)
    
    def init_app(self, app: Flask, **kwargs):
        """
        Initialize the extension with Flask app.
        
        Args:
            app: Flask application instance
            **kwargs: Additional configuration options (url_prefix, blueprint_name, etc.)
        """
        self.app = app
        
        # Allow overriding url_prefix and blueprint_name via init_app (app factory pattern)
        if 'url_prefix' in kwargs and not self.url_prefix:
            self.url_prefix = kwargs['url_prefix']
        if 'blueprint_name' in kwargs and not self.blueprint_name:
            self.blueprint_name = kwargs['blueprint_name']
        
        # Load default configuration
        self._load_config(app)
        
        # Track which models are custom vs default
        self._custom_models = {
            'user': self.user_model is not None,
            'role': self.role_model is not None,
        }
        
        # Initialize components
        self._init_database(app)
        self._init_jwt(app)
        self._init_cache_detection(app)  # Detect cache if available
        self._init_limiter(app)
        self._init_cors(app)
        self._init_csrf_origin_guard(app)
        self._init_security(app)
        self._init_oauth(app, **kwargs)
        self._init_routes(app)
        
        # Store in app.extensions
        if not hasattr(app, 'extensions'):
            app.extensions = {}
        app.extensions['authsvc'] = self

        self._warn_about_redirect_allowlist(app)
        
        logger.info("Flask-AuthSvc initialized successfully")

    def _effective_post_login_redirect_url(self, app):
        return (app.config.get('POST_LOGIN_REDIRECT_URL')
                or self.post_login_redirect_url
                or 'http://localhost:3000')

    def _warn_about_redirect_allowlist(self, app):
        """One startup warning when only the post-login origin is allowed.

        Since 0.3.0 the OAuth redirect_uri and the password-reset redirect_url
        are always checked against the allowlist. An app that never set
        AUTHSVC_ALLOWED_REDIRECT_ORIGINS / _URLS only allows the origin of
        POST_LOGIN_REDIRECT_URL / FRONTEND_URL, which silently sends every
        other frontend (a preview deploy, a second domain) to the default URL.
        """
        if app.config.get('AUTHSVC_ALLOWED_REDIRECT_ORIGINS') or app.config.get(
                'AUTHSVC_ALLOWED_REDIRECT_URLS'):
            return
        try:
            from flask_headless_auth.utils.redirect import get_allowed_redirect_origins
            origins = sorted(get_allowed_redirect_origins(app))
        except Exception:
            origins = []
        logger.warning(
            "flask-headless-auth: AUTHSVC_ALLOWED_REDIRECT_ORIGINS is not set, so OAuth "
            "redirect_uri and password-reset redirect_url values are only accepted for %s "
            "(the POST_LOGIN_REDIRECT_URL / FRONTEND_URL origin). Anything else falls back to "
            "the post-login URL. List every frontend origin in AUTHSVC_ALLOWED_REDIRECT_ORIGINS.",
            origins or ['(none)'])
    
    def _load_config(self, app):
        """Load default configuration."""
        from flask_headless_auth.config import DEFAULT_CONFIG
        
        # Set defaults (don't override existing config)
        for key, value in DEFAULT_CONFIG.items():
            app.config.setdefault(key, value)

        # Fail fast on a typo'd transport instead of silently picking one.
        from flask_headless_auth.managers.token_manager import get_oauth_token_transport
        transport = get_oauth_token_transport(app.config)
        global _warned_query_transport
        if (transport == 'query' and app.config.get('AUTHSVC_ENABLE_OAUTH', True)
                and not _warned_query_transport):
            _warned_query_transport = True
            logger.warning(
                "AUTHSVC_OAUTH_TOKEN_TRANSPORT='query' is deprecated: OAuth logins that "
                "deliver tokens in the redirect URL put them in the query string, where "
                "they leak into browser history, server/proxy logs and Referer headers. "
                "Upgrade the frontend to @headlesskits/react-headless-auth >= 1.3.0, then "
                "set AUTHSVC_OAUTH_TOKEN_TRANSPORT='code' (recommended) or 'fragment'. "
                "'query' remains the default in 0.3.x for backward compatibility.")
    
    def _init_database(self, app):
        """Initialize database."""
        from flask_headless_auth import extensions
        
        # ALWAYS use existing db if available
        if 'sqlalchemy' in app.extensions:
            logger.info("Using existing SQLAlchemy from app.extensions")
            self.db = app.extensions['sqlalchemy']
            # Update extensions BEFORE any models are imported
            extensions.set_db(self.db)
        else:
            logger.info("Creating new SQLAlchemy instance")
            self.db = extensions.get_db()
            self.db.init_app(app)
        
        # Create default models only for slots the caller hasn't already
        # overridden, and only for features that are actually enabled.
        # Table prefix is configurable per app (e.g. 'mrscribe_', 'brakit_'),
        # or '' for an app on its own dedicated database. _load_config()
        # (called earlier in init_app) already ran app.config.setdefault(...)
        # for every DEFAULT_CONFIG key including AUTHSVC_TABLE_PREFIX, so a
        # bare .get() here always finds a value, so no second inline default
        # needed (a mismatched one used to live here: 'authsvc_' vs the real
        # default 'authsvc', dead code that only ever misled readers).
        from flask_headless_auth.default_models import create_default_models
        table_prefix = app.config.get('AUTHSVC_TABLE_PREFIX')
        (default_user, default_role, default_permission,
         default_blacklisted_token, default_mfa_token,
         default_password_reset_token, default_user_activity_log,
         default_oauth_token, default_audit_log, default_user_session,
         default_activity_log, _) = create_default_models(
            self.db, table_prefix=table_prefix,
            enable_rbac=app.config.get('AUTHSVC_ENABLE_RBAC', True),
            enable_mfa=app.config.get('AUTHSVC_ENABLE_MFA', True),
            enable_oauth=app.config.get('AUTHSVC_ENABLE_OAUTH', True),
            enable_audit=app.config.get('AUTHSVC_ENABLE_AUDIT', True),
        )
        
        # Use custom models where provided, defaults otherwise
        self.user_model = self.user_model or default_user
        self.role_model = self.role_model or default_role
        self.permission_model = self.permission_model or default_permission
        self.blacklisted_token_model = self.blacklisted_token_model or default_blacklisted_token
        self.mfa_token_model = self.mfa_token_model or default_mfa_token
        self.password_reset_token_model = self.password_reset_token_model or default_password_reset_token
        self.user_activity_log_model = self.user_activity_log_model or default_user_activity_log
        self.oauth_token_model = self.oauth_token_model or default_oauth_token
        
        # Audit models (new)
        self.audit_log_model = self.audit_log_model or default_audit_log
        self.user_session_model = self.user_session_model or default_user_session
        self.activity_log_model = self.activity_log_model or default_activity_log
        
        # Validate user model schema (industry best practice: fail fast at startup)
        if self._custom_models['user']:
            self._validate_user_model_schema()
        
        if self._custom_models['user'] or self._custom_models['role']:
            logger.info(f"Using custom models: {', '.join([k for k,v in self._custom_models.items() if v])}")
        else:
            logger.info("Using all default models")
        
        # Create tables within app context
        with app.app_context():
            # Models are now defined (either default or custom)
            # Just create the tables
            self.db.create_all()
            logger.info(f"Database tables created for models: {self.user_model.__tablename__}")
    
    def _init_jwt(self, app):
        """Initialize JWT."""
        from flask_headless_auth.extensions import get_jwt
        
        self.jwt = get_jwt()

        # NOTE: this key is "jwt", not "flask-jwt-extended" (the key
        # JWTManager.init_app actually registers under) - so this check is
        # always True and init_app always runs. Deliberately NOT "fixed" to
        # the correct key here: if a consuming app ever creates its own
        # JWTManager(app) before AuthSvc, correcting this key would skip
        # self.jwt.init_app(app) entirely, leaving self.jwt (and the
        # blacklist/error loaders registered on it below) permanently
        # disconnected from the app - silently disabling logout/blacklist
        # checking instead of fixing the "app's own loaders get overwritten"
        # problem it looks like it would fix. Properly supporting "app
        # brought its own JWTManager" needs this library's loaders attached
        # to WHICHEVER manager ends up registered, not assumed to always be
        # self.jwt - a real redesign, not a one-line key correction. None of
        # the three current consuming apps create their own JWTManager, so
        # this is inert today either way.
        if 'jwt' not in app.extensions:
            self.jwt.init_app(app)
        
        # Setup JWT blacklist checker
        # Need to capture self to access blacklisted_token_model and db
        blacklisted_token_model = self.blacklisted_token_model
        db = self.db
        # Deliberately NOT `cache = self.cache` here: _init_jwt runs BEFORE
        # _init_cache_detection in init_app's sequence, so a snapshot taken
        # at this point would always be None, permanently, even after
        # self.cache gets correctly set moments later. Confirmed live
        # (2026-09-19): the write side worked and the key really landed in
        # Redis with the right TTL, but this snapshot bug meant the read
        # side never once actually checked it, so every read silently fell
        # through to the DB path, masking the bug because that fallback is
        # also correct, just not the fast path this was built for. `self`
        # is captured by the closure below regardless, so reading
        # `self.cache` at call time (not here) always sees the live value.

        @self.jwt.token_in_blocklist_loader
        def check_if_token_blacklisted(jwt_header, jwt_payload):
            if _jti_is_blacklisted(jwt_header, jwt_payload):
                return True
            return self._session_is_revoked(jwt_payload)

        def _jti_is_blacklisted(jwt_header, jwt_payload):
            # This runs on EVERY JWT-protected request, the hottest path
            # in the whole app. If a cache (Redis, via Flask-Caching) is
            # configured, it's the sole source of truth: blacklist_token_
            # authsvc (token_manager.py) writes here synchronously on
            # logout with a TTL matching the token's own remaining
            # lifetime, so a cache miss means "not blacklisted," not
            # "unknown". This is the standard JWT-revocation pattern and
            # removes MySQL from this path entirely. Falls back to the
            # original DB query only when no cache is configured, so apps
            # without Redis keep working exactly as before.
            from flask_headless_auth.managers.token_manager import TokenManager
            if self.cache is not None:
                try:
                    jti = jwt_payload['jti']
                    hit = bool(self.cache.get(TokenManager.BLACKLIST_CACHE_KEY.format(jti=jti)))
                    # A miss is only authoritative when every worker shares
                    # the cache (Redis/Memcached/filesystem). With a
                    # per-process SimpleCache a logout recorded by worker A is
                    # invisible to worker B, so the revoked token kept working
                    # there; fall through to the DB in that case.
                    if hit or _cache_is_shared(self.cache):
                        return hit
                except Exception as e:
                    logger.warning(f"Blacklist cache check failed, falling back to DB: {e}")
            try:
                jti = jwt_payload['jti']
                return blacklisted_token_model.query.filter_by(jti=jti).first() is not None
            except Exception as e:
                # This runs on EVERY JWT-protected request. Without the
                # rollback, a transient DB error here (not just a schema
                # mismatch, any dropped connection/deadlock) leaves the
                # session poisoned for the rest of this request, and the
                # exact same failure mode that took down a sibling package's
                # production app twice (PendingRollbackError cascading to
                # every subsequent DB-touching request on this worker).
                db.session.rollback()
                logger.warning(f"Token blacklist check failed (schema mismatch?): {e}")
                return False  # Assume not blacklisted if we can't check

        # By default, flask-jwt-extended's expired/invalid/missing/revoked
        # token callbacks are completely silent - they return a JSON error
        # response straight to the client with no application-level log
        # line anywhere. That means every auth failure (an expired access
        # token, a 401 on /token/refresh because the refresh token itself
        # is missing/expired/invalid, a blacklisted token after logout) is
        # invisible server-side: nothing to grep, nothing to alert on, no
        # way to tell "this session genuinely needed a re-login" apart from
        # "the refresh endpoint is broken" after the fact. Each loader
        # below logs one line with what's actually knowable (identity +
        # token type for expired/revoked, which have the decoded payload;
        # just the reason string for invalid/missing, which don't) and then
        # delegates to flask-jwt-extended's own default callback for the
        # actual response - so this is additive observability only, never
        # a change to the response body/status code any existing consumer
        # (frontend or otherwise) already depends on.
        #
        # Each registration is guarded on the current callback still being
        # flask-jwt-extended's own default - so if a consuming app already
        # registered its own loader (on this same shared JWTManager
        # singleton, before calling AuthSvc(app)) that app's loader wins
        # instead of being silently clobbered. None of the three current
        # consuming apps do this today (grepped), but a future one might.
        #
        # Log levels are split deliberately, not uniformly WARNING: an
        # expired ACCESS token and a missing token are the normal, expected
        # shape of every refresh cycle and every anonymous page load - at
        # WARNING they'd drown out the signal that's actually worth
        # alerting on, which is an expired/invalid/revoked REFRESH token
        # (that one genuinely means "this session needs a real re-login").
        from flask import request
        from flask_jwt_extended.default_callbacks import (
            default_expired_token_callback,
            default_invalid_token_callback,
            default_revoked_token_callback,
            default_unauthorized_callback,
        )

        identity_claim = app.config.get("JWT_IDENTITY_CLAIM", "sub")

        # 0.3.0: the default bodies ({"msg": ...}) gain the package-wide
        # error keys (error, code, message). "msg" is kept unchanged.
        def _with_code(result, code):
            try:
                response, status = result
                body = response.get_json(silent=True) or {}
                if isinstance(body, dict):
                    from flask import current_app as _app
                    msg = body.get(_app.config.get('JWT_ERROR_MESSAGE_KEY', 'msg'))
                    body.setdefault('error', code)
                    body.setdefault('code', code)
                    body.setdefault('message', msg if isinstance(msg, str) and msg else code)
                    from flask import jsonify as _jsonify
                    return _jsonify(body), status
            except Exception:
                pass
            return result

        if self.jwt._expired_token_callback is default_expired_token_callback:
            @self.jwt.expired_token_loader
            def _log_expired_token(jwt_header, jwt_payload):
                token_type = jwt_payload.get("type")
                level = logging.WARNING if token_type == "refresh" else logging.INFO
                logger.log(
                    level,
                    "JWT expired: identity=%r token_type=%r path=%r",
                    jwt_payload.get(identity_claim), token_type, request.path,
                )
                return _with_code(default_expired_token_callback(jwt_header, jwt_payload),
                                  'token_expired')

        if self.jwt._invalid_token_callback is default_invalid_token_callback:
            @self.jwt.invalid_token_loader
            def _log_invalid_token(error_string):
                logger.warning("JWT invalid: reason=%r path=%r", error_string, request.path)
                return _with_code(default_invalid_token_callback(error_string), 'token_invalid')

        if self.jwt._unauthorized_callback is default_unauthorized_callback:
            @self.jwt.unauthorized_loader
            def _log_unauthorized(error_string):
                # INFO, not WARNING: this fires on every anonymous
                # page-load auth check (e.g. a frontend's /check-auth or
                # /user/@me probe before login) - routine, not actionable.
                logger.info("JWT missing: reason=%r path=%r", error_string, request.path)
                return _with_code(default_unauthorized_callback(error_string), 'token_missing')

        if self.jwt._revoked_token_callback is default_revoked_token_callback:
            @self.jwt.revoked_token_loader
            def _log_revoked_token(jwt_header, jwt_payload):
                logger.warning(
                    "JWT revoked: identity=%r token_type=%r path=%r",
                    jwt_payload.get(identity_claim), jwt_payload.get("type"), request.path,
                )
                return _with_code(default_revoked_token_callback(jwt_header, jwt_payload),
                                  'token_revoked')

        self._init_user_lookup(app)

        logger.info("JWT initialized")
    
    def _session_is_revoked(self, jwt_payload):
        """Access tokens die with their session (logout, revoke, ban, expiry).

        Refresh tokens are not checked here: /token/refresh validates the
        session itself (touch_session) and answers SESSION_INACTIVE.
        """
        try:
            if jwt_payload.get('type') != 'access':
                return False
            from flask import current_app as _app
            if not _app.config.get('AUTHSVC_REJECT_REVOKED_SESSIONS', True):
                return False
            audit_mgr = getattr(self, 'audit_manager', None)
            session_id = jwt_payload.get('session_id')
            if audit_mgr is None or not session_id:
                return False
            return audit_mgr.is_session_revoked(session_id)
        except Exception as exc:
            logger.warning(f"Session revocation check failed (treating as alive): {exc}")
            return False

    def _init_user_lookup(self, app):
        """Register a user_lookup_loader backed by the identity resolver.

        Every JWT-protected request (this package's routes AND the app's own
        @jwt_required views) then rejects, with 401 SESSION_INACTIVE and
        cleared cookies, a token whose user was deleted or deactivated, or
        whose ``id`` claim no longer matches the account that now owns the
        ``sub`` email. ``flask_jwt_extended.current_user`` becomes the User
        model instance (a dict for custom repositories).

        Skipped when the app registered its own loader first, or when
        AUTHSVC_USER_LOOKUP_ON_REQUEST is False.
        """
        if not app.config.get('AUTHSVC_USER_LOOKUP_ON_REQUEST', True):
            return
        existing = getattr(self.jwt, '_user_lookup_callback', None)
        if existing is not None and not getattr(existing, '_authsvc_owned', False):
            logger.info("App registered its own user_lookup_loader; AuthSvc's is not installed")
            return

        def _authsvc_user_lookup(jwt_header, jwt_data):
            from flask import current_app as _app
            from flask_headless_auth.identity import (
                resolve_user_model_from_claims, resolve_user_from_claims)
            authsvc = _app.extensions.get('authsvc')
            repo = getattr(authsvc, 'user_repository', None)
            if repo is None or not _app.config.get('AUTHSVC_USER_LOOKUP_ON_REQUEST', True):
                return {'id': jwt_data.get('id'),
                        'email': jwt_data.get(_app.config.get('JWT_IDENTITY_CLAIM', 'sub'))}
            try:
                user = resolve_user_model_from_claims(jwt_data, repo)
                if user is NotImplemented:
                    user = resolve_user_from_claims(jwt_data, repo)
                    active = bool(user) and user.get('is_active', True) is not False
                else:
                    active = user is not None and getattr(user, 'is_active', True) is not False
            except Exception as exc:
                # Fail open, like the blacklist check: a DB blip must not log
                # every user out. The route's own lookups still run.
                try:
                    authsvc.db.session.rollback()
                except Exception:
                    pass
                logger.warning(f"JWT user lookup failed (allowing request): {exc}")
                return {'id': jwt_data.get('id'),
                        'email': jwt_data.get(_app.config.get('JWT_IDENTITY_CLAIM', 'sub')),
                        '_authsvc_lookup_failed': True}
            return user if active else None

        _authsvc_user_lookup._authsvc_owned = True
        self.jwt.user_lookup_loader(_authsvc_user_lookup)

        if getattr(self.jwt, '_user_lookup_error_callback', None) is not None:
            from flask_jwt_extended.default_callbacks import default_user_lookup_error_callback
            if self.jwt._user_lookup_error_callback is default_user_lookup_error_callback:
                @self.jwt.user_lookup_error_loader
                def _authsvc_user_lookup_error(jwt_header, jwt_data):
                    from flask import jsonify, make_response, request as _request
                    from flask_jwt_extended import unset_jwt_cookies
                    logger.info("JWT rejected: user gone, inactive or re-emailed (user_id=%r path=%r)",
                                jwt_data.get('id'), _request.path)
                    response = make_response(jsonify({
                        'msg': 'Session is no longer valid. Please log in again.',
                        'error': 'Session is no longer valid. Please log in again.',
                        'error_code': 'SESSION_INACTIVE',
                        'code': 'session_inactive',
                        'message': 'Your session is no longer valid. Please sign in again.',
                    }), 401)
                    unset_jwt_cookies(response)
                    return response

    def _init_cache_detection(self, app):
        """
        Detect and use existing cache if available (optional).
        
        Cache is optional for flask-headless-auth:
        - If present: Uses it for performance optimization (caching user sessions)
        - If absent: Works perfectly fine without it (direct DB queries)
        
        Supports multiple cache implementations:
        - Redis via Flask-Caching
        - Simple/filesystem cache
        - Any cache in app.extensions
        """
        # Check for cache in extensions (try multiple possible keys)
        if 'cache' in app.extensions:
            cache_obj = app.extensions['cache']
            # Handle dict wrapper (some setups store cache in a dict)
            if isinstance(cache_obj, dict):
                self.cache = next(iter(cache_obj.values()))
                logger.info("✅ Cache detected (key: 'cache', unwrapped from dict) - caching enabled for performance")
            else:
                self.cache = cache_obj
                logger.info("✅ Cache detected (key: 'cache') - caching enabled for performance")
        elif 'flask_caching' in app.extensions:
            cache_obj = app.extensions['flask_caching']
            # Handle dict wrapper (some setups store cache in a dict)
            if isinstance(cache_obj, dict):
                self.cache = next(iter(cache_obj.values()))
                logger.info("✅ Cache detected (key: 'flask_caching', unwrapped from dict) - caching enabled for performance")
            else:
                self.cache = cache_obj
                logger.info("✅ Cache detected (key: 'flask_caching') - caching enabled for performance")
        else:
            self.cache = None
            logger.info("ℹ️  No cache detected - operating without cache (direct DB queries, slightly slower but fully functional)")
    
    def _init_cache_old(self, app):
        """Initialize cache."""
        from flask_headless_auth.extensions import get_cache
        
        self.cache = get_cache()
        
        if 'cache' not in app.extensions:
            self.cache.init_app(app)
        else:
            # Extract cache from extensions dict if needed
            if isinstance(app.extensions['cache'], dict):
                self.cache = next(iter(app.extensions['cache'].values()))
            else:
                self.cache = app.extensions['cache']
    
    def _init_limiter(self, app):
        """Initialize rate limiter."""
        from flask_headless_auth.extensions import get_limiter
        
        if app.config.get('RATELIMIT_ENABLED', True):
            # Flask-Limiter only parses RATELIMIT_DEFAULT as one string
            # ("a; b"). Before 0.3.0 the key was never read (constructor
            # defaults won), so apps that set it as a list worked by accident;
            # now that it is honoured a list raised ValueError on every
            # request (or was silently swallowed with RATELIMIT_SWALLOW_ERRORS).
            default_limits = app.config.get('RATELIMIT_DEFAULT')
            if isinstance(default_limits, (list, tuple)):
                app.config['RATELIMIT_DEFAULT'] = '; '.join(
                    str(v).strip() for v in default_limits if str(v).strip())
            existing = app.extensions.get('limiter')
            if existing:
                if isinstance(existing, (set, list, tuple)):
                    self.limiter = next(
                        (lim for lim in existing if getattr(lim, 'initialized', True)),
                        None,
                    ) or next(iter(existing), None)
                else:
                    self.limiter = existing
            else:
                self.limiter = get_limiter()
                self.limiter.init_app(app)
    
    #: Headers every frontend of this package sends.
    _CORS_BASE_ALLOW_HEADERS = ('Content-Type', 'Authorization', 'X-Requested-With', 'X-Request-ID')

    def _cors_origins(self, app):
        """``(origins, wildcard)`` for CORS. See AUTHSVC_CORS_ORIGINS."""
        from flask_headless_auth.utils.redirect import get_allowed_redirect_origins, _origin_of

        configured = app.config.get('AUTHSVC_CORS_ORIGINS')
        if isinstance(configured, str):
            # Treat empty/whitespace string (common from getenv defaults) as unset
            # so derived origins are used instead of turning CORS off.
            configured = [o.strip() for o in configured.split(',') if o.strip()] if configured.strip() else None
        elif configured is not None:
            try:
                configured = [o.strip() for o in configured if isinstance(o, str) and o.strip()]
            except TypeError:
                configured = None

        if configured is not None:
            if '*' in configured:
                return ['*'], True
            return [o.rstrip('/') for o in configured], False

        # Derived default: the same first-party origins the redirect
        # allowlist trusts, plus the effective post-login URL.
        origins = set(get_allowed_redirect_origins(app))
        post_login_origin = _origin_of(self._effective_post_login_redirect_url(app).rstrip('/'))
        if post_login_origin:
            origins.add(post_login_origin)
        return sorted(origins), False

    def _init_cors(self, app):
        """Initialize CORS (app wide, as before 0.3.0).

        Never combines a wildcard with credentials. 0.2.x defaulted to
        ``['*']`` with ``supports_credentials=True``, which flask-cors serves
        by reflecting the caller's Origin: any website could read
        cookie-authenticated responses, /token/refresh included.
        """
        from flask_cors import CORS

        origins, wildcard = self._cors_origins(app)
        extra_headers = app.config.get('AUTHSVC_CORS_EXTRA_ALLOW_HEADERS') or []
        if isinstance(extra_headers, str):
            extra_headers = [h.strip() for h in extra_headers.split(',') if h.strip()]
        allow_headers = list(dict.fromkeys(list(self._CORS_BASE_ALLOW_HEADERS) + list(extra_headers)))
        expose_headers = app.config.get('AUTHSVC_CORS_EXPOSE_HEADERS')
        if expose_headers is None:
            expose_headers = ['Authorization', 'Content-Type', 'X-Request-ID']
        elif isinstance(expose_headers, str):
            expose_headers = [h.strip() for h in expose_headers.split(',') if h.strip()]
        methods = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']

        if wildcard:
            logger.warning(
                "AUTHSVC_CORS_ORIGINS contains '*': serving CORS for any origin WITHOUT "
                "credentials (cookies and credentialed fetches will not work cross-origin). "
                "List your frontend origins instead.")
            CORS(app, origins='*', supports_credentials=False, send_wildcard=True,
                 allow_headers=allow_headers, methods=methods, expose_headers=list(expose_headers))
            self.cors_origins = ['*']
            return

        if not origins:
            logger.warning(
                "No CORS origins configured or derivable (AUTHSVC_CORS_ORIGINS, "
                "AUTHSVC_ALLOWED_REDIRECT_ORIGINS, POST_LOGIN_REDIRECT_URL, FRONTEND_URL); "
                "cross-origin browser requests will be refused.")
            self.cors_origins = []
            return

        CORS(
            app,
            origins=origins,
            supports_credentials=True,
            allow_headers=allow_headers,
            methods=methods,
            expose_headers=list(expose_headers),
        )
        self.cors_origins = list(origins)
        logger.info(f"CORS initialized for {origins}")

    _CSRF_UNSAFE_METHODS = frozenset({'POST', 'PUT', 'PATCH', 'DELETE'})

    def _init_csrf_origin_guard(self, app):
        """Reject cross-site, cookie-authenticated writes (app wide).

        CORS only protects requests that trigger a preflight. A plain HTML
        ``<form method="post">`` from another site does not: the browser sends
        it with the JWT cookies attached (``SameSite=None`` deployments, or a
        sibling subdomain under ``Lax``/``Strict``), and body-less endpoints
        such as ``/logout`` or a payments ``/cancel`` act on it. flask-jwt-
        extended's double-submit CSRF check is off by default here, so this
        guard closes the gap: an unsafe request that carries a JWT cookie and
        no ``Authorization`` header must come from the request's own host or
        a trusted origin (the CORS allowlist plus
        ``AUTHSVC_CSRF_TRUSTED_ORIGINS``).

        Requests without ``Origin`` and ``Referer`` are allowed: browsers send
        ``Origin`` on every cross-site POST, so a missing one means a
        non-browser client. Disable with ``AUTHSVC_CSRF_ORIGIN_CHECK = False``;
        exempt path prefixes with ``AUTHSVC_CSRF_EXEMPT_PATHS``.
        """
        from urllib.parse import urlsplit
        from flask import request
        from flask_headless_auth.utils.errors import error_response
        from flask_headless_auth.utils.redirect import _origin_of

        def _as_list(value):
            if not value:
                return []
            if isinstance(value, str):
                return [v.strip() for v in value.split(',') if v.strip()]
            return [v for v in value if isinstance(v, str) and v.strip()]

        @app.before_request
        def _authsvc_csrf_origin_guard():
            if not app.config.get('AUTHSVC_CSRF_ORIGIN_CHECK', True):
                return None
            if request.method not in self._CSRF_UNSAFE_METHODS:
                return None
            if request.headers.get('Authorization'):
                return None  # bearer auth: a cross-site form cannot set this header
            cookie_names = (
                app.config.get('JWT_ACCESS_COOKIE_NAME', 'access_token_cookie'),
                app.config.get('JWT_REFRESH_COOKIE_NAME', 'refresh_token_cookie'),
            )
            if not any(name in request.cookies for name in cookie_names):
                return None
            path = request.path or '/'
            exempt_paths = _as_list(app.config.get('AUTHSVC_CSRF_EXEMPT_PATHS'))
            if any(path == p or path.startswith(p.rstrip('/') + '/') for p in exempt_paths):
                return None

            origin = request.headers.get('Origin')
            if origin is None:
                referer = request.headers.get('Referer')
                if not referer:
                    return None
                origin = _origin_of(referer)
            origin = (origin or '').strip().rstrip('/')

            if origin and origin != 'null':
                origin_lower = origin.lower()
                parsed_origin = urlsplit(origin_lower)
                if (
                    parsed_origin.scheme == (request.scheme or '').lower()
                    and parsed_origin.netloc == (request.host or '').lower()
                ):
                    return None
                trusted = {o.rstrip('/').lower() for o in (self.cors_origins or []) if o != '*'}
                trusted.update(o.rstrip('/').lower() for o in _as_list(app.config.get('AUTHSVC_CSRF_TRUSTED_ORIGINS')))
                if origin_lower in trusted:
                    return None

            logger.warning(
                "Rejected cross-site cookie-authenticated %s %s from origin %r "
                "(add it to AUTHSVC_CORS_ORIGINS or AUTHSVC_CSRF_TRUSTED_ORIGINS if it is yours)",
                request.method, path, origin or None)
            return error_response(
                'csrf_origin_rejected',
                'Cross-site request rejected', 403)

    def _init_security(self, app):
        """Initialize security headers."""
        from flask_talisman import Talisman

        force_https = app.config.get('AUTHSVC_FORCE_HTTPS', False)

        csp = {
            'default-src': ["'self'", "'unsafe-inline'", "'unsafe-eval'", '*.com'],
            'img-src': ['*', 'self', 'blob:', 'data:']
        }

        Talisman(app, force_https=force_https, content_security_policy=csp)

        # CSRF Protection: Flask-WTF is an optional extra (`pip install
        # flask-headless-auth[csrf]`), not a hard dependency, since this is
        # the only thing in the library that needs it and most apps leave
        # WTF_CSRF_ENABLED off (double-submit CSRF isn't needed when JWTs
        # are delivered via SameSite cookies or Authorization headers
        # rather than ambient browser session cookies). Importing inside
        # this branch, not unconditionally above, means apps that never
        # enable this don't need flask-wtf installed at all.
        if app.config.get('WTF_CSRF_ENABLED', False):
            try:
                from flask_wtf.csrf import CSRFProtect
            except ImportError as e:
                raise ImportError(
                    "WTF_CSRF_ENABLED is True but flask-wtf isn't installed. "
                    "Install it with: pip install flask-headless-auth[csrf]"
                ) from e
            CSRFProtect(app)
    
    def _init_oauth(self, app, **kwargs):
        """Initialize OAuth providers."""
        if not app.config.get('AUTHSVC_ENABLE_OAUTH', True):
            return
        
        from flask_headless_auth.oauth import configure_oauth
        configure_oauth(app, **kwargs)
        
        logger.info("OAuth providers initialized")
    
    def _init_routes(self, app):
        """Register auth routes and RBAC routes."""
        from flask_headless_auth.routes import create_auth_blueprint
        
        # Priority: instance url_prefix > config > default
        url_prefix = self.url_prefix or app.config.get('AUTHSVC_URL_PREFIX', '/api/auth')
        
        # Create unique blueprint name from User model's tablename or use provided
        # This ensures each AuthSvc instance gets a unique blueprint
        if self.blueprint_name:
            blueprint_name = self.blueprint_name
        else:
            user_table = self.user_model.__tablename__
            blueprint_name = f'authsvc_{user_table}'.replace('_users', '')
        
        # Get post-login redirect URL from config or instance variable
        # Priority: app config > instance variable > default
        post_login_redirect_url = self._effective_post_login_redirect_url(app)

        # The user data-access layer: injected by the app, or the default
        # SQLAlchemy repository over the configured models.
        if self.user_repository is None:
            from flask_headless_auth.data_access import SQLAlchemyUserRepository
            self.user_repository = SQLAlchemyUserRepository(
                user_model=self.user_model,
                blacklisted_token_model=self.blacklisted_token_model,
                mfa_token_model=self.mfa_token_model,
                password_reset_token_model=self.password_reset_token_model,
                user_activity_log_model=self.user_activity_log_model,
            )
        
        # Create blueprint with model classes and cache
        auth_bp = create_auth_blueprint(
            user_model=self.user_model,
            blacklisted_token_model=self.blacklisted_token_model,
            mfa_token_model=self.mfa_token_model,
            password_reset_token_model=self.password_reset_token_model,
            user_activity_log_model=self.user_activity_log_model,
            cache=self.cache,  # Pass cache (can be None)
            blueprint_name=blueprint_name,
            post_login_redirect_url=post_login_redirect_url,
            cache_key_prefix=self.cache_key_prefix,  # Monorepo support
            user_data_access=self.user_repository,
            limiter=self.limiter,
        )
        app.register_blueprint(auth_bp, url_prefix=url_prefix)
        
        logger.info(f"Auth routes registered at {url_prefix} (blueprint: {blueprint_name})")
        logger.info(f"OAuth post-login redirect URL: {post_login_redirect_url}")
        
        # Register RBAC management routes (if RBAC is enabled)
        if app.config.get('AUTHSVC_ENABLE_RBAC', True):
            self._init_rbac_routes(app, blueprint_name)
        
        # Register audit and session management routes (if enabled)
        if app.config.get('AUTHSVC_ENABLE_AUDIT', True):
            self._init_audit_routes(app, blueprint_name)
        
        # Register admin user-management routes (if enabled)
        if app.config.get('AUTHSVC_ENABLE_ADMIN', True):
            self._init_admin_routes(app, blueprint_name)
    
    def _init_rbac_routes(self, app, base_blueprint_name):
        """Register RBAC management routes."""
        from flask_headless_auth.routes.rbac import create_rbac_blueprint
        
        rbac_url_prefix = app.config.get('AUTHSVC_RBAC_URL_PREFIX', '/api/rbac')
        rbac_blueprint_name = f'{base_blueprint_name}_rbac'
        
        rbac_bp = create_rbac_blueprint(
            role_model=self.role_model,
            permission_model=self.permission_model,
            user_model=self.user_model,
            cache=self.cache,
            blueprint_name=rbac_blueprint_name,
        )
        app.register_blueprint(rbac_bp, url_prefix=rbac_url_prefix)
        
        logger.info(f"RBAC routes registered at {rbac_url_prefix} (blueprint: {rbac_blueprint_name})")
    
    def _init_audit_routes(self, app, base_blueprint_name):
        """Register audit and session management routes."""
        from flask_headless_auth.managers.audit_manager import AuditManager
        from flask_headless_auth.routes.audit import create_audit_blueprint
        
        # Create audit manager
        self.audit_manager = AuditManager(
            audit_log_model=self.audit_log_model,
            user_session_model=self.user_session_model,
            activity_log_model=self.activity_log_model
        )
        
        audit_url_prefix = app.config.get('AUTHSVC_AUDIT_URL_PREFIX', '/api/audit')
        audit_blueprint_name = f'{base_blueprint_name}_audit'
        
        audit_bp = create_audit_blueprint(
            audit_manager=self.audit_manager,
            blueprint_name=audit_blueprint_name
        )
        app.register_blueprint(audit_bp, url_prefix=audit_url_prefix)
        
        logger.info(f"Audit routes registered at {audit_url_prefix} (blueprint: {audit_blueprint_name})")
    
    def _init_admin_routes(self, app, base_blueprint_name):
        """Register admin user-management routes (Clerk / Supabase pattern)."""
        from flask_headless_auth.routes.admin import create_admin_blueprint
        
        # Ensure audit_manager exists (admin routes depend on it for sessions/logging)
        if not hasattr(self, 'audit_manager'):
            from flask_headless_auth.managers.audit_manager import AuditManager
            self.audit_manager = AuditManager(
                audit_log_model=self.audit_log_model,
                user_session_model=self.user_session_model,
                activity_log_model=self.activity_log_model
            )
        
        admin_url_prefix = app.config.get('AUTHSVC_ADMIN_URL_PREFIX', '/api/admin')
        admin_blueprint_name = f'{base_blueprint_name}_admin'
        
        admin_bp = create_admin_blueprint(
            user_model=self.user_model,
            audit_manager=self.audit_manager,
            blueprint_name=admin_blueprint_name,
        )
        app.register_blueprint(admin_bp, url_prefix=admin_url_prefix)
        
        logger.info(f"Admin routes registered at {admin_url_prefix} (blueprint: {admin_blueprint_name})")
    
    def _validate_user_model_schema(self):
        """
        Validate that custom User model has all required fields.
        
        This is an industry best practice: fail fast at startup with clear error messages
        rather than cryptic runtime KeyErrors in production.
        
        Raises:
            ValueError: If required fields are missing with helpful error message
        """
        required_fields = {
            # Core auth fields (CRITICAL)
            'id': 'Integer primary key',
            'email': 'String(255), unique, indexed',
            'password_hash': 'String(1024)',
            
            # Auth flags (CRITICAL - used in login flow)
            'is_verified': 'Boolean, default=False',
            'is_active': 'Boolean, default=True',
            'mfa_enabled': 'Boolean, default=False',  # Used in routes/auth.py:88
            
            # Provider field (CRITICAL - used for OAuth)
            'provider': 'String(50), default="local"',
        }
        
        missing_fields = []
        for field_name, field_desc in required_fields.items():
            if not hasattr(self.user_model, field_name):
                missing_fields.append(f"  - {field_name}: {field_desc}")
        
        if missing_fields:
            table_name = getattr(self.user_model, '__tablename__', 'unknown')
            error_msg = (
                f"\n\n{'='*80}\n"
                f"❌ USER MODEL SCHEMA VALIDATION FAILED\n"
                f"{'='*80}\n\n"
                f"Your custom User model '{self.user_model.__name__}' (table: '{table_name}')\n"
                f"is missing required fields:\n\n"
                f"{chr(10).join(missing_fields)}\n\n"
                f"These fields are required by flask-headless-auth and MUST be added to your model.\n\n"
                f"Example fix:\n\n"
                f"class {self.user_model.__name__}(db.Model, UserMixin):\n"
                f"    __tablename__ = '{table_name}'\n\n"
                f"    # Core auth fields (REQUIRED)\n"
                f"    id = db.Column(db.Integer, primary_key=True)\n"
                f"    email = db.Column(db.String(255), unique=True, nullable=False, index=True)\n"
                f"    password_hash = db.Column(db.String(1024))\n\n"
                f"    # Auth flags (REQUIRED)\n"
                f"    is_verified = db.Column(db.Boolean, nullable=False, default=False)\n"
                f"    is_active = db.Column(db.Boolean, nullable=False, default=True)\n"
                f"    mfa_enabled = db.Column(db.Boolean, nullable=False, default=False)\n\n"
                f"    # Provider (REQUIRED for OAuth)\n"
                f"    provider = db.Column(db.String(50), nullable=False, default='local')\n\n"
                f"    # ... your custom fields ...\n\n"
                f"After adding these fields, run database migration:\n"
                f"  ALTER TABLE {table_name} ADD COLUMN <field_name> <field_type>;\n\n"
                f"Documentation: https://github.com/Dhruvagnihotri/flask-headless-auth#schema\n"
                f"{'='*80}\n"
            )
            raise ValueError(error_msg)

    # ==================================================================
    # TOKEN RE-ISSUANCE (for role/permission changes)
    # ==================================================================
    #
    # Use these methods when your app changes a user's role or permissions
    # and you need to issue fresh tokens with updated JWT claims.
    #
    # Example (after assigning admin role during onboarding):
    #
    #     authsvc = current_app.extensions['authsvc']
    #     user_dict = {'id': user.id, 'email': user.email, 'role_id': user.role_id, ...}
    #     tokens = authsvc.create_tokens_for_user(user_dict)
    #     response = make_response(jsonify({...}), 201)
    #     authsvc.set_token_cookies(response, tokens)
    #     return response

    def create_tokens_for_user(self, user_dict, audit_action=None):
        """
        Create fresh access + refresh tokens for a user.

        Automatically resolves role name and permissions from the database,
        embeds them in JWT claims, and handles session/audit tracking.

        This is the recommended way to re-issue tokens after a role change
        (e.g. user becomes admin after creating a practice). The consuming
        app should NOT call create_access_token / create_refresh_token
        directly.

        Args:
            user_dict: Dict with at least 'id', 'email', 'role_id'.
                       Optional: 'first_name', 'last_name', 'provider'.
            audit_action: Audit trail label (default: 'token.reissue').

        Returns:
            dict: {'access_token': str, 'refresh_token': str,
                   'expires_in': int, 'access_token_expires_at': int}
                   (the last two since 0.3.0; None when access tokens
                   never expire)
        """
        from flask_headless_auth.managers.token_manager import TokenManager
        from flask_jwt_extended import get_jwt

        # Reuse existing session from current JWT (don't create a duplicate).
        # Returns None when called outside a request/JWT context (e.g. background job),
        # which causes generate_token_authsvc to create a new session instead.
        reuse_session_id = None
        try:
            reuse_session_id = get_jwt().get('session_id')
        except Exception:
            pass

        tm = TokenManager()
        return tm.generate_token_authsvc(
            user_dict,
            audit_action=audit_action or 'token.reissue',
            reuse_session_id=reuse_session_id,
        )

    def set_token_cookies(self, response, tokens):
        """
        Set access and refresh token cookies on a Flask response.

        Respects the app's AUTHSVC_TOKEN_DELIVERY config:
        - 'cookies_only': sets cookies for browser requests (no-op for
          non-browser clients -- the caller is responsible for including
          tokens in the response body when needed).
        - 'body_only': no-op (tokens are already in the response body).
        - 'dual': always sets cookies for browser requests.

        Args:
            response: Flask Response object to set cookies on.
            tokens: Dict with 'access_token' and 'refresh_token'
                    (as returned by create_tokens_for_user).
        """
        from flask_headless_auth.utils.request import is_browser_request
        from flask_jwt_extended import set_access_cookies, set_refresh_cookies

        delivery_mode = self.app.config.get('AUTHSVC_TOKEN_DELIVERY', 'cookies_only')

        if delivery_mode == 'body_only':
            return

        if is_browser_request() or delivery_mode == 'dual':
            set_access_cookies(response, tokens['access_token'])
            set_refresh_cookies(response, tokens['refresh_token'])

    # ==================================================================
    # AUTH LIFECYCLE HOOKS (Supabase Auth Hooks parity)
    # ==================================================================

    def hook(self, hook_name):
        """
        Decorator to register an auth lifecycle hook.

        Available hooks:
            before_signup, after_signup, before_login, after_login,
            before_logout, after_logout, custom_access_token,
            before_token_refresh, after_token_refresh,
            before_password_change, after_password_change,
            before_mfa_verify, after_mfa_verify,
            on_oauth_login, before_oauth_link, on_oauth_account_takeover,
            on_user_created, before_role_assign, after_role_assign,
            before_email_change, after_email_change,
            before_account_delete, after_account_delete,
            send_verification_email, send_password_reset_email,
            send_welcome_email, send_mfa_code

        Usage::

            auth = AuthSvc()

            @auth.hook('before_signup')
            def validate_email_domain(user_data):
                if not user_data['email'].endswith('@company.com'):
                    raise ValueError('Only company emails allowed')

            @auth.hook('custom_access_token')
            def add_org_claims(user, claims):
                claims['tenant_id'] = lookup_tenant(user['id'])
                return claims

            @auth.hook('send_verification_email')
            def send_verify(user, token):
                url = f"https://myapp.com/confirm-email?token={token}"
                send_email(to=user['email'], subject='Verify', body=url)

            @auth.hook('send_password_reset_email')
            def send_reset(user, token):
                url = f"https://myapp.com/reset-password?token={token}"
                send_email(to=user['email'], subject='Reset', body=url)

        Args:
            hook_name: One of the supported hook names

        Returns:
            Decorator function
        """
        def decorator(fn):
            self.hooks.register(hook_name, fn)
            return fn
        return decorator

    def on(self, hook_name, fn):
        """
        Programmatic hook registration (non-decorator style).

        Usage::
            auth.on('after_login', my_callback)
        """
        self.hooks.register(hook_name, fn)
        return self

    # ==================================================================
    # CURRENT USER, MAINTENANCE, PROVIDER REGISTRY (0.3.0)
    # ==================================================================

    def get_current_user(self):
        """The user dict for the current request's JWT (None if none).

        Same as ``flask_headless_auth.get_current_user()``.
        """
        from flask_headless_auth.identity import get_current_user
        return get_current_user()

    def purge_expired_oauth_codes(self):
        """Delete burned one-time OAuth codes whose TTL has passed.

        Every redeemed ``oauth_code`` leaves a row in the token blacklist
        table (that row is what makes the code single use). They are useless
        after ``AUTHSVC_OAUTH_CODE_TTL`` seconds. The library already purges
        them opportunistically (at most every
        ``AUTHSVC_OAUTH_CODE_PURGE_INTERVAL`` seconds per process); call this
        from a scheduler for a deterministic cleanup. Needs an app context.
        Returns the number of rows deleted.
        """
        from flask_headless_auth.managers.oauth_code import purge_expired_codes
        return purge_expired_codes(self.user_repository)

    def register_oauth_provider(self, name, *, authorize_url, token_url, userinfo_url=None,
                                scopes=('openid', 'email', 'profile'), profile_mapper=None,
                                client_id_key=None, client_secret_key=None,
                                extra_authorize_params=None, pkce=True):
        """Add an OAuth 2.0 / OIDC provider without editing the package.

        The provider gets ``GET {prefix}/login/<name>`` and
        ``GET {prefix}/auth/<name>/callback`` (same delivery, MFA, browser
        binding and redirect rules as Google). Credentials come from
        ``<NAME>_CLIENT_ID`` / ``<NAME>_CLIENT_SECRET`` unless
        ``client_id_key`` / ``client_secret_key`` name other config keys.

        ``profile_mapper(userinfo: dict, token_response: dict) -> dict`` must
        return at least ``email`` and ``email_verified`` (True only when the
        provider guarantees the person controls that address; anything else
        is rejected with ``oauth_email_unverified``). Optional keys:
        ``first_name``, ``last_name``. The default mapper reads standard OIDC
        claims (``email``, ``email_verified``, ``given_name``, ``family_name``).

        ``google`` and ``microsoft`` are built in and cannot be replaced.
        """
        from flask_headless_auth.oauth.providers import register_custom_provider
        provider = register_custom_provider(
            name, authorize_url=authorize_url, token_url=token_url,
            userinfo_url=userinfo_url, scopes=scopes, profile_mapper=profile_mapper,
            client_id_key=client_id_key, client_secret_key=client_secret_key,
            extra_authorize_params=extra_authorize_params, pkce=pkce)
        self.oauth_providers[provider.name] = provider
        return provider
