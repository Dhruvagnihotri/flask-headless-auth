"""
flask_headless_auth.identity
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Who does this JWT belong to?

The JWT ``sub`` claim is the user's email (``get_jwt_identity()`` returns it,
and apps rely on that). An email is not a stable identifier, though: after
``/change-email`` the old address is free, and somebody else can register
it. Resolving a token by ``sub`` alone would then hand the old token's
holder the NEW owner's account.

Since 0.3.0 every lookup inside this package goes through
:func:`resolve_user_from_claims`:

* Tokens minted by 0.3.0+ carry an ``id`` claim. The user is loaded by that
  id, and the token is rejected (``None``) when the user is gone or when the
  user's CURRENT email no longer matches ``sub`` (the email changed after the
  token was issued).
* Legacy tokens without ``id`` fall back to the email lookup.

Apps get the same answer from :func:`get_current_user` (exported at package
level) and from flask-jwt-extended's ``current_user`` / ``get_current_user()``,
because AuthSvc registers a ``user_lookup_loader`` that uses this resolver
(unless the app registered its own, or set
``AUTHSVC_USER_LOOKUP_ON_REQUEST = False``).
"""

import logging

from flask import current_app, g

from flask_headless_auth.utils.validation import normalize_email

logger = logging.getLogger(__name__)

_G_KEY = '_authsvc_current_user'


def _authsvc():
    try:
        return current_app.extensions.get('authsvc')
    except Exception:
        return None


def get_user_repository():
    """The user data-access object AuthSvc is using (None before init)."""
    authsvc = _authsvc()
    return getattr(authsvc, 'user_repository', None) if authsvc else None


def _identity_claim_key():
    return current_app.config.get('JWT_IDENTITY_CLAIM', 'sub')


def emails_match(a, b):
    """Case-insensitive, whitespace-insensitive email comparison."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return normalize_email(a) == normalize_email(b)


def resolve_user_model_from_claims(claims, user_data_access=None):
    """Like :func:`resolve_user_from_claims` but returns the ORM instance.

    Cheap (one primary-key lookup, no ``to_dict()``), which is why the
    per-request ``user_lookup_loader`` uses it. Returns ``NotImplemented``
    when the repository is not SQLAlchemy based (a custom data-access
    object), in which case callers fall back to the dict resolver.
    """
    if not claims:
        return None
    repo = user_data_access or get_user_repository()
    model = getattr(repo, 'User', None) if repo is not None else None
    finder = getattr(repo, '_find_user_model_by_email', None)
    if model is None or finder is None:
        return NotImplemented
    sub = claims.get(_identity_claim_key())
    user_id = claims.get('id')
    if user_id is not None:
        try:
            obj = repo.db.session.get(model, user_id)
        except Exception:
            obj = model.query.get(user_id)
        if obj is None:
            return None
        if sub is not None and not emails_match(getattr(obj, 'email', None), sub):
            logger.info(
                "JWT rejected: user %s's email changed after the token was issued", user_id)
            return None
        return obj
    if not isinstance(sub, str) or not sub:
        return None
    return finder(sub)


def resolve_user_from_claims(claims, user_data_access=None):
    """Return the user dict for decoded JWT ``claims``, or None.

    None means "this token does not identify a current user": the user was
    deleted, or (for tokens with an ``id`` claim) the account's email has
    changed since the token was issued. Callers must treat None as
    unauthenticated. Deactivated users ARE returned; callers decide what an
    inactive account may still do.
    """
    if not claims:
        return None
    repo = user_data_access or get_user_repository()
    if repo is None:
        return None
    obj = resolve_user_model_from_claims(claims, repo)
    if obj is not NotImplemented:
        return repo._to_dict(obj) if obj is not None else None
    sub = claims.get(_identity_claim_key())
    user_id = claims.get('id')

    if user_id is not None:
        user = repo.get_user_by_id(user_id)
        if not user:
            return None
        current_email = user.get('email') if isinstance(user, dict) else None
        if current_email is None:
            # A custom to_dict() that omits email: confirm via the email
            # lookup that sub still points at this same account.
            by_email = repo.find_user_by_email(sub) if isinstance(sub, str) else None
            if not by_email or by_email.get('id') != user.get('id'):
                return None
            return user
        if sub is not None and not emails_match(current_email, sub):
            logger.info(
                "JWT rejected: user %s's email changed after the token was issued", user_id)
            return None
        return user

    if not isinstance(sub, str) or not sub:
        return None
    return repo.find_user_by_email(sub)


def resolve_current_user(claims=None):
    """Resolver for the current request, memoized on ``flask.g``."""
    if claims is None:
        from flask_jwt_extended import get_jwt
        claims = get_jwt()
    jti = claims.get('jti') if claims else None
    cached = getattr(g, _G_KEY, None)
    if cached is not None and cached[0] == jti:
        return cached[1]
    user = resolve_user_from_claims(claims)
    try:
        setattr(g, _G_KEY, (jti, user))
    except Exception:
        pass
    return user


def get_current_user():
    """The user dict for the JWT on the current request (None if none).

    Call it inside a ``@jwt_required()`` view. Returns None when there is no
    verified JWT or when the token no longer maps to a current user.
    """
    try:
        from flask_jwt_extended import get_jwt
        claims = get_jwt()
    except Exception:
        return None
    if not claims:
        return None
    return resolve_current_user(claims)


def forget_current_user():
    """Drop the per-request memo (after the user row changed mid-request)."""
    try:
        if hasattr(g, _G_KEY):
            delattr(g, _G_KEY)
    except Exception:
        pass
