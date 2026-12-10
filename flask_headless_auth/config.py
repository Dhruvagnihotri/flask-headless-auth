"""
flask_headless_auth.config
~~~~~~~~~~~~~~~~~~~~

Default configuration for Flask-AuthSvc.
"""

DEFAULT_CONFIG = {
    # Core settings
    'AUTHSVC_URL_PREFIX': '/api/auth',
    'AUTHSVC_TABLE_PREFIX': 'authsvc',
    
    # Features
    'AUTHSVC_ENABLE_OAUTH': True,
    'AUTHSVC_ENABLE_MFA': True,
    'AUTHSVC_ENABLE_RBAC': True,
    
    # RBAC settings
    'AUTHSVC_RBAC_URL_PREFIX': '/api/rbac',       # URL prefix for RBAC management routes
    'AUTHSVC_RBAC_ADMIN_ROLE': 'admin',             # Role name with full RBAC management access
    'AUTHSVC_RBAC_ADMIN_PERMISSION': 'rbac.admin',  # Permission for RBAC management access
    'AUTHSVC_CACHE_PERMISSIONS': True,               # Cache permission lookups for performance
    'AUTHSVC_PERMISSION_CACHE_TTL': 300,             # Cache TTL in seconds (5 min default)
    
    # Admin user-management (Clerk / Supabase pattern)
    'AUTHSVC_ENABLE_ADMIN': True,                    # Enable admin user-management routes
    'AUTHSVC_ADMIN_URL_PREFIX': '/api/admin',        # URL prefix for admin routes
    
    # Audit & Session Management (Supabase GoTrue parity)
    'AUTHSVC_ENABLE_AUDIT': True,                    # Enable audit logging and session tracking
    'AUTHSVC_AUDIT_URL_PREFIX': '/api/audit',        # URL prefix for audit routes
    'AUTHSVC_SESSION_TIMEOUT_MINUTES': None,         # Hard session timeout (None = no timeout)
    'AUTHSVC_SINGLE_SESSION_PER_USER': False,        # Enforce single session per user
    'AUTHSVC_SESSION_INACTIVITY_TIMEOUT': None,      # Inactivity timeout in minutes
    'AUTHSVC_PURGE_REVOKED_AFTER_DAYS': 30,          # Auto-delete revoked session rows after N days (like Supabase pg_cron)
    'AUTHSVC_MAX_LOGIN_ATTEMPTS': 5,                 # Max failed logins per client IP in the window
    'AUTHSVC_MAX_LOGIN_ATTEMPTS_PER_ACCOUNT': 10,    # Max failed logins per account in the window (None/0 = off)
    'AUTHSVC_LOGIN_ATTEMPT_WINDOW': 30,              # Time window for login attempts (minutes)

    # Per-request session/user checks (0.3.0)
    'AUTHSVC_USER_LOOKUP_ON_REQUEST': True,          # user_lookup_loader: reject tokens of deleted, banned or re-emailed users
    'AUTHSVC_REJECT_REVOKED_SESSIONS': True,         # reject access tokens whose session was revoked or expired
    'AUTHSVC_SESSION_CHECK_CACHE_SECONDS': 10,       # per-process cache for the session liveness check

    # Route rate limits (Flask-Limiter syntax). None or '' disables one.
    # Only active when RATELIMIT_ENABLED is true.
    'AUTHSVC_RATE_LIMIT_LOGIN': '20 per minute; 200 per hour',
    'AUTHSVC_RATE_LIMIT_REGISTER': '10 per minute; 100 per hour',
    'AUTHSVC_RATE_LIMIT_VERIFY_MFA': '10 per minute; 50 per hour',
    'AUTHSVC_RATE_LIMIT_OAUTH_EXCHANGE': '30 per minute',
    'AUTHSVC_RATE_LIMIT_PASSWORD_RESET': '5 per minute; 30 per hour',
    'AUTHSVC_PASSWORD_RESET_COOLDOWN_SECONDS': 60,   # min gap between reset emails to one account (0 = off)

    # Extra User columns apps may let clients write (0.3.0). Both are added to
    # the built-in profile allowlist; AUTHSVC_USER_UPDATABLE_FIELDS still
    # replaces that list entirely when set.
    'AUTHSVC_USER_EXTRA_UPDATABLE_FIELDS': None,     # /register and /update_user
    'AUTHSVC_SIGNUP_EXTRA_FIELDS': None,             # /register only
    
    # Token Delivery Configuration
    # Options: 'cookies_only' (most secure), 'body_only' (APIs), 'dual' (flexible)
    'AUTHSVC_TOKEN_DELIVERY': 'cookies_only',  # Industry standard: secure by default

    # How OAuth callbacks put tokens in the frontend redirect URL when the
    # delivery mode puts them in the URL at all (never for cookies_only
    # browser logins). 'query' is the legacy default (deprecated: tokens land
    # in browser history and server logs); 'fragment' uses #access_token=...;
    # 'code' sends ?oauth_code=<one-time code> for POST /oauth/exchange.
    'AUTHSVC_OAUTH_TOKEN_TRANSPORT': 'query',
    'AUTHSVC_OAUTH_CODE_TTL': 60,                    # seconds a one-time OAuth code stays valid
    'AUTHSVC_OAUTH_CODE_PURGE_INTERVAL': 600,        # seconds between opportunistic purges of burned codes (0 = off)
    'AUTHSVC_OAUTH_BIND_STATE_TO_BROWSER': True,     # login CSRF guard: state must come back to the browser that started it
    'AUTHSVC_OAUTH_PKCE': True,                      # send a PKCE S256 challenge to Google/Microsoft

    # MFA one-time codes (delivered by the app's send_mfa_code hook)
    'AUTHSVC_MFA_CODE_TTL': 300,                     # seconds
    'AUTHSVC_MFA_MAX_ATTEMPTS': 5,                   # wrong guesses before every outstanding code is destroyed
    'AUTHSVC_MFA_TICKET_TTL': 300,                   # seconds an mfa_ticket from /login or OAuth stays valid
    
    # JWT settings
    # Where backend ACCEPTS tokens FROM (not where it sends them)
    'JWT_TOKEN_LOCATION': ['cookies', 'headers'],  # Accept from both for flexibility
    'JWT_HEADER_NAME': 'Authorization',
    'JWT_HEADER_TYPE': 'Bearer',
    'JWT_ACCESS_TOKEN_EXPIRES': 900,  # 15 minutes (industry standard, not 1 hour)
    'JWT_REFRESH_TOKEN_EXPIRES': 2592000,  # 30 days
    'JWT_COOKIE_CSRF_PROTECT': False,  # Not needed with SameSite=Strict
    'JWT_COOKIE_SECURE': True,  # HTTPS only
    'JWT_COOKIE_HTTPONLY': True,  # XSS protection
    'JWT_COOKIE_SAMESITE': 'Strict',  # CSRF protection (industry standard)
    'JWT_BLACKLIST_ENABLED': True,
    
    # Security
    'AUTHSVC_FORCE_HTTPS': False,
    # None = derive from AUTHSVC_ALLOWED_REDIRECT_ORIGINS / _URLS,
    # POST_LOGIN_REDIRECT_URL and FRONTEND_URL (0.2.x defaulted to ['*'],
    # which flask-cors turned into "reflect any origin, with credentials").
    # An explicit '*' is served WITHOUT credentials.
    'AUTHSVC_CORS_ORIGINS': None,
    'AUTHSVC_CORS_EXTRA_ALLOW_HEADERS': [],
    'AUTHSVC_CORS_EXPOSE_HEADERS': ['Authorization', 'Content-Type', 'X-Request-ID'],
    # Reject unsafe (POST/PUT/PATCH/DELETE) requests that carry a JWT cookie,
    # no Authorization header, and an Origin/Referer that is neither the
    # request's own host nor a CORS/trusted origin. App wide, because a
    # cross-site <form> POST skips CORS preflight entirely.
    'AUTHSVC_CSRF_ORIGIN_CHECK': True,
    'AUTHSVC_CSRF_TRUSTED_ORIGINS': [],
    'AUTHSVC_CSRF_EXEMPT_PATHS': [],
    'WTF_CSRF_ENABLED': False,
    
    # Cache
    'CACHE_TYPE': 'SimpleCache',
    'CACHE_DEFAULT_TIMEOUT': 300,
    
    # Rate limiting
    'RATELIMIT_ENABLED': True,
    'RATELIMIT_DEFAULT': '50000 per day; 5000 per hour',
}

