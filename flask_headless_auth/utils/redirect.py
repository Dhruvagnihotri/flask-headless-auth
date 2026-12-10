"""
flask_headless_auth.utils.redirect
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Redirect URL validation (CWE-601 open redirect guard) and URL helpers.

Every client-supplied redirect target the library handles goes through
``validate_redirect_url()`` before it is used or handed to a hook:

* ``redirect_url`` on ``POST /request-password-reset`` (validated before the
  ``send_password_reset_email`` hook sees it; a rejected value becomes None)
* ``redirect_uri`` on ``GET /login/<provider>`` (a rejected value falls back
  to the configured post-login URL)

The allowlist is the union of:

* ``AUTHSVC_ALLOWED_REDIRECT_URLS`` (historically used for email links)
* ``AUTHSVC_ALLOWED_REDIRECT_ORIGINS`` (historically used for OAuth)
* the origin of the configured post-login URL (``POST_LOGIN_REDIRECT_URL``
  or ``AuthSvc(post_login_redirect_url=...)``) and of ``FRONTEND_URL``

Only the origin (scheme + host + port) is compared. Path and query are kept
exactly as the caller sent them.
"""

import logging
from typing import Iterable, Optional, Set
from urllib.parse import urlsplit, urlunsplit, quote

from flask import current_app

logger = logging.getLogger(__name__)

_ALLOWED_SCHEMES = ('http', 'https')


def _origin_of(url) -> Optional[str]:
    """Return the normalised ``scheme://host[:port]`` of an absolute URL, or None."""
    if not url or not isinstance(url, str):
        return None
    url = url.strip()
    # Control characters, whitespace and backslashes are treated differently
    # by browsers and by urllib, which is exactly the gap open-redirect
    # payloads live in. Refuse them outright instead of guessing.
    if any(ch.isspace() or ord(ch) < 0x20 or ch == '\\' for ch in url):
        return None
    try:
        parts = urlsplit(url)
        # Accessing .port validates it (raises ValueError on garbage).
        parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in _ALLOWED_SCHEMES or not parts.netloc:
        return None
    if '@' in parts.netloc:
        # userinfo (https://trusted.com@evil.com) is never legitimate here.
        return None
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def _as_list(value) -> Iterable[str]:
    if not value:
        return []
    if isinstance(value, str):
        return [v for v in value.split(',')]
    try:
        return list(value)
    except TypeError:
        return []


def get_allowed_redirect_origins(app=None) -> Set[str]:
    """
    Return the set of origins redirects may point at.

    Union of ``AUTHSVC_ALLOWED_REDIRECT_URLS``, ``AUTHSVC_ALLOWED_REDIRECT_ORIGINS``,
    the configured post-login URL and ``FRONTEND_URL``. A bare ``'*'`` entry
    is ignored (it never matched before either; wildcards are not supported).
    """
    app = app or current_app
    config = app.config
    candidates = []
    candidates.extend(_as_list(config.get('AUTHSVC_ALLOWED_REDIRECT_URLS')))
    candidates.extend(_as_list(config.get('AUTHSVC_ALLOWED_REDIRECT_ORIGINS')))
    candidates.append(config.get('POST_LOGIN_REDIRECT_URL'))
    candidates.append(config.get('FRONTEND_URL'))
    authsvc = app.extensions.get('authsvc') if hasattr(app, 'extensions') else None
    candidates.append(getattr(authsvc, 'post_login_redirect_url', None))

    origins = set()
    for entry in candidates:
        if not isinstance(entry, str) or entry.strip() in ('', '*'):
            continue
        origin = _origin_of(entry.strip().rstrip('/'))
        if origin:
            origins.add(origin)
    return origins


def validate_redirect_url(url: Optional[str]) -> Optional[str]:
    """
    Validate a frontend-supplied redirect URL against the configured allowlist.

    Rules:
        1. URL must be absolute http(s) with a host, no userinfo, no
           whitespace/control characters or backslashes.
        2. Its origin (scheme + host + port) must be in
           ``get_allowed_redirect_origins()``.
        3. Path/query/fragment are preserved; only the origin is checked.
        4. Returns None if the URL is missing, malformed or not allowed.

    Rejections are logged with the origin only, never the full URL (the query
    can carry tokens).

    Returns:
        The validated URL (stripped of surrounding whitespace) or None.
    """
    if not url or not isinstance(url, str):
        return None
    url = url.strip()
    origin = _origin_of(url)
    if origin is None:
        logger.warning("Redirect URL rejected (not an absolute http(s) URL)")
        return None

    allowed = get_allowed_redirect_origins()
    if not allowed:
        logger.warning(
            "No redirect allowlist configured (AUTHSVC_ALLOWED_REDIRECT_URLS / "
            "AUTHSVC_ALLOWED_REDIRECT_ORIGINS / POST_LOGIN_REDIRECT_URL); "
            "rejecting redirect to origin %r", origin)
        return None

    if origin in allowed:
        return url

    logger.warning("Redirect URL rejected (origin %r not in allowlist)", origin)
    return None


def resolve_redirect_url(requested: Optional[str], default: Optional[str]) -> Optional[str]:
    """Return ``requested`` if it validates, otherwise ``default``.

    ``default`` is server configuration (the post-login URL), so it is trusted
    and returned as-is.
    """
    if requested:
        validated = validate_redirect_url(requested)
        if validated:
            return validated
    return default


def append_query_params(url: str, params, drop_keys=()) -> str:
    """
    Append ``params`` to ``url``'s query string, keeping the existing path and
    query byte-for-byte (apart from removing any pre-existing keys listed in
    ``drop_keys`` or about to be set). The fragment is preserved.
    """
    parts = urlsplit(url)
    reserved = set(drop_keys) | {k for k, _ in _items(params)}
    kept = [seg for seg in parts.query.split('&') if seg and _query_key(seg) not in reserved]
    added = [f"{quote(str(k), safe='')}={quote(str(v), safe='')}" for k, v in _items(params)]
    query = '&'.join(kept + added)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def set_fragment_params(url: str, params, drop_query_keys=()) -> str:
    """Replace ``url``'s fragment with ``params`` (form-encoded). Query is kept."""
    parts = urlsplit(url)
    reserved = set(drop_query_keys)
    kept = [seg for seg in parts.query.split('&') if seg and _query_key(seg) not in reserved]
    fragment = '&'.join(f"{quote(str(k), safe='')}={quote(str(v), safe='')}" for k, v in _items(params))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, '&'.join(kept), fragment))


def _items(params):
    return params.items() if hasattr(params, 'items') else list(params)


def _query_key(segment: str) -> str:
    from urllib.parse import unquote_plus
    return unquote_plus(segment.split('=', 1)[0])
