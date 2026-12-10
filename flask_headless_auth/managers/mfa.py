"""
flask_headless_auth.managers.mfa
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

MFA challenges and tickets.

A challenge is a 6 digit one-time code stored in the MFA token table and
handed to the app's ``send_mfa_code(user, code)`` hook for delivery.

An ``mfa_ticket`` is what the client holds between the first factor (password
or OAuth) and ``POST /verify-mfa``. It is an itsdangerous signature over
``{"uid", "cid", "purpose": "mfa"}`` with a dedicated salt, valid for
``AUTHSVC_MFA_TICKET_TTL`` seconds (default 300). It identifies the user and
the challenge, proves the first factor succeeded, and is useless on its own:
the code is still required, and it can't be used as (or turned into) a
session token by anything except /verify-mfa.
"""

import logging
import secrets
from datetime import datetime, timedelta

from flask import current_app
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

logger = logging.getLogger(__name__)

MFA_TICKET_SALT = 'flask-headless-auth.mfa-ticket.v1'
_MAX_TICKET_LENGTH = 2048


class MFANotConfigured(RuntimeError):
    """No send_mfa_code hook is registered, so a code can't be delivered."""


def _serializer():
    secret = current_app.config.get('SECRET_KEY')
    if not secret:
        raise RuntimeError("SECRET_KEY must be configured for MFA tickets")
    return URLSafeTimedSerializer(secret, salt=MFA_TICKET_SALT)


def _ticket_ttl():
    try:
        return max(1, int(current_app.config.get('AUTHSVC_MFA_TICKET_TTL', 300)))
    except (TypeError, ValueError):
        return 300


def _hooks():
    try:
        authsvc = current_app.extensions.get('authsvc')
        return getattr(authsvc, 'hooks', None)
    except Exception:
        return None


def issue_mfa_ticket(user_id, challenge_id):
    return _serializer().dumps({'uid': user_id, 'cid': challenge_id, 'purpose': 'mfa'})


def read_mfa_ticket(ticket):
    """Return the ticket's user id, or None (bad signature, expired, malformed)."""
    if not isinstance(ticket, str) or not ticket or len(ticket) > _MAX_TICKET_LENGTH:
        return None
    try:
        payload = _serializer().loads(ticket, max_age=_ticket_ttl())
    except SignatureExpired:
        logger.info("MFA ticket rejected: expired")
        return None
    except BadSignature:
        logger.info("MFA ticket rejected: bad signature")
        return None
    except Exception:
        return None
    if not isinstance(payload, dict) or payload.get('purpose') != 'mfa':
        return None
    return payload.get('uid')


def start_challenge(user_data_access, user):
    """Create and send a fresh code for ``user``; return its mfa_ticket.

    Raises MFANotConfigured when no ``send_mfa_code`` hook is registered.
    """
    hooks = _hooks()
    if not (hooks and hooks.has_hooks('send_mfa_code')):
        raise MFANotConfigured()

    ttl = int(current_app.config.get('AUTHSVC_MFA_CODE_TTL', 300))
    code = f"{secrets.randbelow(10 ** 6):06d}"
    invalidate = getattr(user_data_access, 'invalidate_mfa_tokens', None)
    if invalidate is not None:
        invalidate(user['id'])  # one live code per user
    user_data_access.create_mfa_token(
        user['id'], code, datetime.utcnow() + timedelta(seconds=ttl))
    hooks.fire('send_mfa_code', user, code)
    return issue_mfa_ticket(user['id'], secrets.token_hex(8))
