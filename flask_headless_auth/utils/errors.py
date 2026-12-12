"""
flask_headless_auth.utils.errors
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

One JSON error shape for every error this package returns.

Every JSON error body carries three keys:

* ``error``: kept exactly as it was before 0.3.0 (some responses used a
  machine code, some a sentence), so existing clients keep working.
* ``code``: a stable snake_case machine code. Clients should branch on this.
* ``message``: human readable English, safe to show to an end user.

New code calls :func:`error_response`. Older call sites that still return
``jsonify({'error': ...})`` get ``code`` and ``message`` filled in by
:func:`install_error_contract`, an ``after_request`` hook attached to every
blueprint this package registers, so nothing slips through without them.
"""

import json
import re

from flask import jsonify

_SNAKE_CODE = re.compile(r'^[a-z][a-z0-9_]*$')

#: Fallback machine codes by HTTP status.
STATUS_CODES = {
    400: 'bad_request',
    401: 'unauthorized',
    403: 'forbidden',
    404: 'not_found',
    405: 'method_not_allowed',
    409: 'conflict',
    413: 'payload_too_large',
    415: 'unsupported_media_type',
    422: 'unprocessable_entity',
    429: 'rate_limited',
    500: 'server_error',
    501: 'not_implemented',
    502: 'bad_gateway',
    503: 'service_unavailable',
}

#: Human messages for machine codes that are used as the ``error`` value.
KNOWN_MESSAGES = {
    'invalid_or_expired_code': 'This sign-in link has expired or was already used. Please sign in again.',
    'account_deactivated': 'Your account has been deactivated. Contact your administrator.',
    'rate_limited': 'Too many requests. Please wait a moment and try again.',
    'invalid_mfa_token': 'The verification code is invalid or has expired.',
    'mfa_ticket_invalid': 'Your verification session has expired. Please sign in again.',
    'session_inactive': 'Your session is no longer valid. Please sign in again.',
    'user_invalid': 'Your session is no longer valid. Please sign in again.',
    'token_expired': 'Your session has expired. Please sign in again.',
    'token_invalid': 'Your session is invalid. Please sign in again.',
    'token_missing': 'You need to sign in to do that.',
    'token_revoked': 'Your session has been revoked. Please sign in again.',
    'oauth_provider_not_configured': 'This sign-in provider is currently unavailable.',
    'oauth_failed': 'Sign-in failed. Please try again.',
}

#: Stable machine codes for the sentence-style ``error`` values the most
#: common routes return. Without these every one of them collapsed to the
#: status fallback ('bad_request' / 'unauthorized'), so a client could not
#: tell "email taken" from "bad email", and an app's own after_request that
#: only adds ``code`` when it is missing (PDFCourt's register diagnostics)
#: never got the chance. Values match the codes PDFCourt already ships.
KNOWN_ERROR_CODES = {
    'Email is already registered': 'email_already_registered',
    'Invalid email format': 'invalid_email_format',
    'Email and password are required': 'missing_credentials',
    'Invalid email or password': 'invalid_credentials',
}

_GENERIC_MESSAGES = {
    400: 'The request could not be processed.',
    401: 'You need to sign in to do that.',
    403: 'You do not have permission to do that.',
    404: 'Not found.',
    429: 'Too many requests. Please wait a moment and try again.',
    500: 'Something went wrong. Please try again.',
}


def _status_code_name(status):
    return STATUS_CODES.get(status, 'server_error' if status >= 500 else 'bad_request')


def _derive_code(body, status):
    error_code = body.get('error_code')
    if isinstance(error_code, str) and error_code.strip():
        return error_code.strip().lower()
    error = body.get('error')
    if isinstance(error, str) and _SNAKE_CODE.match(error):
        return error
    if isinstance(error, str) and error in KNOWN_ERROR_CODES:
        return KNOWN_ERROR_CODES[error]
    return _status_code_name(status)


def _derive_message(body, code, status):
    for key in ('error', 'msg', 'message'):
        value = body.get(key)
        if isinstance(value, str) and value and not _SNAKE_CODE.match(value):
            return value
    return KNOWN_MESSAGES.get(code) or _GENERIC_MESSAGES.get(
        status, 'Something went wrong. Please try again.')


def apply_error_contract(body, status):
    """Return ``body`` with ``error``, ``code`` and ``message`` all present."""
    if not isinstance(body, dict):
        return body
    body = dict(body)
    code = body.get('code') if isinstance(body.get('code'), str) and body.get('code') else None
    code = code or _derive_code(body, status)
    body['code'] = code
    if not isinstance(body.get('message'), str) or not body.get('message'):
        body['message'] = _derive_message(body, code, status)
    if 'error' not in body:
        body['error'] = body.get('msg') if isinstance(body.get('msg'), str) else code
    return body


def error_body(code, message=None, error=None, **extra):
    """Build an error dict. ``error`` defaults to ``code`` when not given."""
    body = {
        'error': error if error is not None else code,
        'code': code,
        'message': message or KNOWN_MESSAGES.get(code) or 'Something went wrong. Please try again.',
    }
    body.update(extra)
    return body


def error_response(code, message=None, status=400, error=None, **extra):
    """``(jsonify(body), status)`` for an error, in the package-wide shape."""
    return jsonify(error_body(code, message, error=error, **extra)), status


def install_error_contract(blueprint):
    """Attach the after_request hook that enforces the shape on ``blueprint``."""

    @blueprint.after_request
    def _authsvc_error_contract(response):
        try:
            if response.status_code < 400 or not response.is_json:
                return response
            body = response.get_json(silent=True)
            if not isinstance(body, dict):
                return response
            if all(isinstance(body.get(k), str) and body.get(k) for k in ('code', 'message')) \
                    and 'error' in body:
                return response
            response.set_data(json.dumps(apply_error_contract(body, response.status_code)))
        except Exception:  # never let the contract hook break a response
            pass
        return response

    @blueprint.errorhandler(429)
    def _authsvc_rate_limited(exc):
        description = getattr(exc, 'description', None)
        body = error_body('rate_limited', error='rate_limited',
                          limit=str(description) if description else None)
        response = jsonify(body)
        response.status_code = 429
        retry_after = None
        try:
            retry_after = exc.get_headers() and dict(exc.get_headers()).get('Retry-After')
        except Exception:
            pass
        if retry_after:
            response.headers['Retry-After'] = retry_after
        return response

    return blueprint
