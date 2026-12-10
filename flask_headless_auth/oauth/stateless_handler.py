"""
Stateless OAuth Handler for Authlib
Works without server-side storage using self-contained signed state parameters
NO REDIS REQUIRED - Just uses Flask's SECRET_KEY

Since 0.3.0 the state is also bound to the browser that started the flow
(login CSRF guard, ``AUTHSVC_OAUTH_BIND_STATE_TO_BROWSER``): ``/login/<provider>``
sets a short-lived HttpOnly cookie holding a hash of the state's nonce, and the
callback refuses a state whose cookie is missing or different. Without it an
attacker could start an OAuth login with THEIR account, stop before the
callback, and trick a victim's browser into finishing it, silently logging
the victim into the attacker's account. The same cookie carries the PKCE
``code_verifier`` (``AUTHSVC_OAUTH_PKCE``).

The React client navigates the browser top level to ``/login/<provider>``
(``window.location.href`` for redirect logins, ``window.open`` for popups),
so the cookie is first party for the backend and comes back on the
provider's top-level redirect to the callback (SameSite=Lax allows that).
"""
import base64
import hashlib
import secrets
import json
import logging
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from flask import current_app, request

BINDING_COOKIE_PREFIX = 'authsvc_oauth_'
_BINDING_SALT = 'flask-headless-auth.oauth-binding.v1'


class OAuthBindingError(ValueError):
    """The callback's state was not started by this browser."""


def _nonce_hash(nonce):
    return hashlib.sha256(str(nonce).encode()).hexdigest()


def make_pkce_pair():
    """``(code_verifier, code_challenge)`` for PKCE S256 (RFC 7636)."""
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
    return verifier, challenge

logger = logging.getLogger(__name__)


class StatelessOAuthStateHandler:
    """
    OAuth state handler that doesn't require Redis or sessions.
    Encodes all data (redirect_uri, nonce) into the state parameter itself.
    State is cryptographically signed to prevent tampering.
    
    This is the industry-standard approach:
    - Used by Auth0, AWS Cognito, Okta
    - No infrastructure dependencies
    - Works with or without cookies
    - Portable and scalable
    """
    
    def __init__(self, secret_key=None, max_age=600):
        """
        Initialize the stateless OAuth handler.
        
        Args:
            secret_key: Secret key for signing (uses Flask SECRET_KEY if None)
            max_age: State expiration time in seconds (default: 10 minutes)
        """
        self.secret_key = secret_key
        self.max_age = max_age
    
    def _get_serializer(self):
        """Get the URL-safe serializer for signing state"""
        secret = self.secret_key or current_app.config.get('SECRET_KEY')
        if not secret:
            raise ValueError("SECRET_KEY must be configured for OAuth")
        return URLSafeTimedSerializer(secret, salt='oauth_state')
    
    def save_state(self, redirect_uri, state=None, custom_data=None):
        """
        Create a self-contained signed state parameter.
        NO server-side storage needed - everything is in the state itself!
        
        Args:
            redirect_uri: Frontend redirect URI to encode in state
            state: Ignored (kept for backward compatibility)
            custom_data: Optional dict of custom data to pass through OAuth flow
                        (e.g., {'promo_code': 'xyz', 'referral': 'abc'})
        
        Returns:
            state: Signed state string containing all data
        """
        # Create state payload with redirect_uri and random nonce
        state_data = {
            'redirect_uri': redirect_uri,
            'nonce': secrets.token_urlsafe(16)  # CSRF protection
        }
        
        # Add custom data if provided
        if custom_data:
            state_data['custom_data'] = custom_data
        
        # Sign and serialize the state data
        serializer = self._get_serializer()
        signed_state = serializer.dumps(state_data)
        
        logger.debug(f"[SelfContainedOAuth] Created signed state (no server storage): {signed_state[:40]}...")
        if custom_data:
            logger.debug(f"[SelfContainedOAuth] State includes custom data: {list(custom_data.keys())}")
        return signed_state
    
    # ------------------------------------------------------------------
    # Browser binding (login CSRF) + PKCE verifier transport
    # ------------------------------------------------------------------

    def _binding_serializer(self):
        secret = self.secret_key or current_app.config.get('SECRET_KEY')
        if not secret:
            raise ValueError("SECRET_KEY must be configured for OAuth")
        return URLSafeTimedSerializer(secret, salt=_BINDING_SALT)

    def browser_binding_for(self, state, code_verifier=None):
        """``(cookie_name, cookie_value)`` binding ``state`` to this browser.

        The name embeds part of the nonce hash, so two sign-ins started in
        parallel (two tabs) each keep their own cookie.
        """
        nonce = self.get_state_data(state).get('nonce')
        digest = _nonce_hash(nonce)
        value = self._binding_serializer().dumps({'h': digest, 'v': code_verifier})
        return f'{BINDING_COOKIE_PREFIX}{digest[:16]}', value

    def set_browser_binding(self, response, state, code_verifier=None, path='/'):
        name, value = self.browser_binding_for(state, code_verifier)
        forwarded_proto = request.headers.get('X-Forwarded-Proto', '')
        secure = request.is_secure or forwarded_proto.split(',')[0].strip().lower() == 'https'
        response.set_cookie(name, value, max_age=self.max_age, httponly=True,
                            secure=secure, samesite='Lax', path=path or '/')
        return name

    def check_browser_binding(self, state_data, cookies, required=True):
        """Return ``(cookie_name, code_verifier)`` for a callback.

        Raises OAuthBindingError when ``required`` and the cookie is missing,
        expired, forged or for a different state. When not required, a bad or
        missing cookie just yields no verifier.
        """
        digest = _nonce_hash(state_data.get('nonce'))
        name = f'{BINDING_COOKIE_PREFIX}{digest[:16]}'
        raw = cookies.get(name)
        if not raw:
            if required:
                raise OAuthBindingError("no browser-binding cookie for this OAuth state")
            return name, None
        try:
            data = self._binding_serializer().loads(raw, max_age=self.max_age)
        except (BadSignature, SignatureExpired) as exc:
            if required:
                raise OAuthBindingError(f"browser-binding cookie rejected: {exc.__class__.__name__}")
            return name, None
        if not isinstance(data, dict) or not secrets.compare_digest(str(data.get('h', '')), digest):
            if required:
                raise OAuthBindingError("browser-binding cookie is for a different OAuth state")
            return name, None
        verifier = data.get('v')
        return name, verifier if isinstance(verifier, str) else None

    def get_redirect_uri(self, state):
        """
        Verify signature and decode state parameter to get redirect_uri.
        
        Args:
            state: Signed state string from OAuth callback
        
        Returns:
            redirect_uri: Decoded redirect URI
        
        Raises:
            ValueError: If state is invalid or expired
        """
        state_data = self.get_state_data(state)
        return state_data.get('redirect_uri')
    
    def get_state_data(self, state):
        """
        Verify signature and decode state parameter to get all state data.
        
        Args:
            state: Signed state string from OAuth callback
        
        Returns:
            dict: Decoded state data containing:
                  - redirect_uri: Frontend redirect URL
                  - custom_data: Dict of custom data passed through OAuth (if any)
                  - nonce: CSRF protection token
        
        Raises:
            ValueError: If state is invalid or expired
        """
        try:
            serializer = self._get_serializer()
            # Verify signature and check expiration
            state_data = serializer.loads(state, max_age=self.max_age)
            
            redirect_uri = state_data.get('redirect_uri')
            custom_data = state_data.get('custom_data', {})
            logger.debug(f"[SelfContainedOAuth] State verified and decoded: {redirect_uri}")
            if custom_data:
                logger.debug(f"[SelfContainedOAuth] State includes custom data: {list(custom_data.keys())}")
            return state_data
            
        except SignatureExpired:
            logger.warning(f"[SelfContainedOAuth] State expired (>{self.max_age}s)")
            raise ValueError("OAuth state expired. Please try logging in again.")
        except BadSignature:
            logger.warning(f"[SelfContainedOAuth] State signature invalid (possible tampering)")
            raise ValueError("Invalid OAuth state. Please try logging in again.")
        except Exception as e:
            logger.warning(f"[SelfContainedOAuth] Error decoding state: {e}")
            raise ValueError(f"Invalid OAuth state: {e}")

