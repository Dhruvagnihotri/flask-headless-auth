"""
flask_headless_auth.managers.oauth_code
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

One-time OAuth login codes for ``AUTHSVC_OAUTH_TOKEN_TRANSPORT = 'code'``.

Instead of putting JWTs in the post-login redirect URL (where they end up in
browser history, proxy/CDN logs and Referer headers), the OAuth callback
redirects with ``?oauth_code=<code>`` and the frontend trades the code for
tokens with ``POST {prefix}/oauth/exchange``.

The code is an itsdangerous ``URLSafeTimedSerializer`` signature over
``{"uid": <user id>, "jti": <random>}`` with a dedicated salt and the app's
``SECRET_KEY``. Nothing secret is stored server side: no JWTs, no code table.
Single use is enforced by burning the jti on first redemption:

1. ``cache.add()`` (atomic in Redis) when a Flask-Caching cache is configured,
   as a fast first gate, and
2. always, an insert into the library's token blacklist table, whose ``jti``
   column is UNIQUE in the default model. The database constraint is what
   makes a second concurrent redemption fail across gunicorn workers.
"""

import logging
import secrets
import time
from datetime import datetime, timedelta

from flask import current_app
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from sqlalchemy.exc import IntegrityError

logger = logging.getLogger(__name__)

OAUTH_CODE_SALT = 'flask-headless-auth.oauth-code.v1'
BURN_PREFIX = 'oauth_code:'
DEFAULT_TTL_SECONDS = 60
_MAX_CODE_LENGTH = 2048


def _serializer():
    secret = current_app.config.get('SECRET_KEY')
    if not secret:
        raise RuntimeError("SECRET_KEY must be configured to issue OAuth codes")
    return URLSafeTimedSerializer(secret, salt=OAUTH_CODE_SALT)


def get_code_ttl():
    try:
        ttl = int(current_app.config.get('AUTHSVC_OAUTH_CODE_TTL', DEFAULT_TTL_SECONDS))
    except (TypeError, ValueError):
        ttl = DEFAULT_TTL_SECONDS
    return max(1, ttl)


def issue_oauth_code(user_id):
    """Return a signed, short-lived, single-use code for ``user_id``."""
    return _serializer().dumps({'uid': user_id, 'jti': secrets.token_hex(16)})


def _burn(jti, user_data_access, cache, ttl):
    """Mark ``jti`` used. Returns True only for the first caller."""
    key = f'{BURN_PREFIX}{jti}'

    if cache is not None:
        try:
            if not cache.add(f'authsvc:{key}', True, timeout=ttl + 30):
                return False
        except Exception as exc:
            # The DB constraint below is still authoritative.
            logger.warning(f"OAuth code cache burn failed, relying on DB: {exc}")

    try:
        if user_data_access.is_token_blacklisted(key):
            return False
        user_data_access.blacklist_token(key)
        return True
    except IntegrityError:
        _rollback(user_data_access)
        return False
    except Exception as exc:
        # Fail closed: an unburnable code must not be redeemable.
        _rollback(user_data_access)
        logger.error(f"OAuth code burn failed, rejecting code: {exc}")
        return False


def _rollback(user_data_access):
    try:
        user_data_access.db.session.rollback()
    except Exception:
        pass


def redeem_oauth_code(code, user_data_access, cache=None):
    """
    Validate ``code`` and burn it. Returns the user id on the first successful
    redemption, None for anything else (bad signature, expired, malformed,
    already used).
    """
    if not isinstance(code, str) or not code or len(code) > _MAX_CODE_LENGTH:
        return None
    ttl = get_code_ttl()
    try:
        payload = _serializer().loads(code, max_age=ttl)
    except SignatureExpired:
        logger.info("OAuth code rejected: expired")
        return None
    except BadSignature:
        logger.info("OAuth code rejected: bad signature")
        return None
    except Exception as exc:
        logger.info(f"OAuth code rejected: {exc.__class__.__name__}")
        return None

    if not isinstance(payload, dict):
        return None
    uid, jti = payload.get('uid'), payload.get('jti')
    if uid is None or not isinstance(jti, str) or not jti:
        return None

    if not _burn(jti, user_data_access, cache, ttl):
        logger.warning(f"OAuth code reuse rejected for user {uid}")
        return None
    return uid


#: Monotonic time of this process's last purge (opportunistic cleanup).
_last_purge = {'at': None}


def purge_expired_codes(user_data_access):
    """Delete burned OAuth codes older than their TTL (plus a minute).

    Each redeemed code leaves one ``oauth_code:<jti>`` row in the token
    blacklist table; once the code itself has expired that row protects
    nothing. Returns the number of rows deleted (0 for data-access objects
    without ``purge_blacklist_entries``).
    """
    purge = getattr(user_data_access, 'purge_blacklist_entries', None)
    if purge is None:
        return 0
    cutoff = datetime.utcnow() - timedelta(seconds=get_code_ttl() + 60)
    deleted = purge(BURN_PREFIX, cutoff)
    if deleted:
        logger.info(f"Purged {deleted} expired one-time OAuth code(s)")
    return deleted


def maybe_purge_expired_codes(user_data_access):
    """Run purge_expired_codes at most every AUTHSVC_OAUTH_CODE_PURGE_INTERVAL
    seconds per process. Never raises."""
    try:
        interval = int(current_app.config.get('AUTHSVC_OAUTH_CODE_PURGE_INTERVAL', 600) or 0)
    except (TypeError, ValueError):
        interval = 600
    if interval <= 0:
        return 0
    now = time.monotonic()
    last = _last_purge['at']
    if last is not None and now - last < interval:
        return 0
    _last_purge['at'] = now
    try:
        return purge_expired_codes(user_data_access)
    except Exception as exc:
        logger.warning(f"OAuth code purge failed (non-fatal): {exc}")
        _rollback(user_data_access)
        return 0
