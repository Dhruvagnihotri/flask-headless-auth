"""
flask_headless_auth.oauth.providers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

OAuth provider configuration.
"""

import re
from dataclasses import dataclass, field
from typing import Callable, Optional, Tuple

from authlib.integrations.flask_client import OAuth

oauth_clients = OAuth()

#: Providers built into this library, in display order.
SUPPORTED_PROVIDERS = ('google', 'microsoft')

_PROVIDER_NAME = re.compile(r'^[a-z][a-z0-9_-]{1,31}$')


def _default_profile_mapper(userinfo, token_response):
    userinfo = userinfo or {}
    verified = userinfo.get('email_verified')
    return {
        'email': userinfo.get('email'),
        'email_verified': verified is True or verified in ('true', 'True', 1),
        'first_name': userinfo.get('given_name') or '',
        'last_name': userinfo.get('family_name') or '',
    }


@dataclass
class OAuthProvider:
    """An app-registered OAuth 2.0 / OIDC provider (see AuthSvc.register_oauth_provider)."""
    name: str
    authorize_url: str
    token_url: str
    userinfo_url: Optional[str] = None
    scopes: Tuple[str, ...] = ('openid', 'email', 'profile')
    profile_mapper: Callable = _default_profile_mapper
    client_id_key: Optional[str] = None
    client_secret_key: Optional[str] = None
    extra_authorize_params: dict = field(default_factory=dict)
    pkce: bool = True

    @property
    def id_key(self):
        return self.client_id_key or f'{self.name.upper()}_CLIENT_ID'

    @property
    def secret_key(self):
        return self.client_secret_key or f'{self.name.upper()}_CLIENT_SECRET'


#: name -> OAuthProvider, filled by register_custom_provider().
CUSTOM_PROVIDERS = {}


def register_custom_provider(name, *, authorize_url, token_url, userinfo_url=None,
                             scopes=('openid', 'email', 'profile'), profile_mapper=None,
                             client_id_key=None, client_secret_key=None,
                             extra_authorize_params=None, pkce=True):
    name = (name or '').strip().lower()
    if not _PROVIDER_NAME.match(name):
        raise ValueError(f"Invalid OAuth provider name {name!r} (use lowercase letters, digits, - or _)")
    if name in SUPPORTED_PROVIDERS:
        raise ValueError(f"'{name}' is built in and cannot be re-registered")
    for url in (authorize_url, token_url):
        if not isinstance(url, str) or not url.startswith('https://'):
            raise ValueError("authorize_url and token_url must be https:// URLs")
    if userinfo_url is not None and not str(userinfo_url).startswith('https://'):
        raise ValueError("userinfo_url must be an https:// URL")
    if isinstance(scopes, str):
        scopes = tuple(scopes.split())
    provider = OAuthProvider(
        name=name, authorize_url=authorize_url, token_url=token_url,
        userinfo_url=userinfo_url, scopes=tuple(scopes or ()),
        profile_mapper=profile_mapper or _default_profile_mapper,
        client_id_key=client_id_key, client_secret_key=client_secret_key,
        extra_authorize_params=dict(extra_authorize_params or {}), pkce=bool(pkce))
    CUSTOM_PROVIDERS[name] = provider
    return provider


def get_custom_provider(name):
    return CUSTOM_PROVIDERS.get(name)


def all_provider_names():
    """Built-in providers first, then app-registered ones in registration order."""
    return tuple(SUPPORTED_PROVIDERS) + tuple(n for n in CUSTOM_PROVIDERS if n not in SUPPORTED_PROVIDERS)


def _config_value(app, key):
    value = app.config.get(key)
    return value.strip() if isinstance(value, str) else None


def is_provider_configured(app, provider):
    """
    True when ``provider`` can actually be used on ``app``: OAuth is enabled
    and both ``<PROVIDER>_CLIENT_ID`` and ``<PROVIDER>_CLIENT_SECRET`` are
    non-empty strings in ``app.config`` (the same keys ``configure_oauth``
    registers the Authlib client from).
    """
    if provider not in SUPPORTED_PROVIDERS and provider not in CUSTOM_PROVIDERS:
        return False
    if not app.config.get('AUTHSVC_ENABLE_OAUTH', True):
        return False
    client_id, client_secret = get_provider_credentials(app, provider)
    return bool(client_id and client_secret)


def get_provider_status(app):
    """``{name: bool}`` for every built-in and app-registered provider."""
    return {name: is_provider_configured(app, name) for name in all_provider_names()}


def get_provider_credentials(app, provider):
    """Return ``(client_id, client_secret)`` for ``provider`` from ``app.config``.

    Values are stripped (a trailing newline from an env file used to end up
    in the token request and fail it); non-strings come back as None.
    """
    custom = CUSTOM_PROVIDERS.get(provider)
    if custom is not None:
        id_key, secret_key = custom.id_key, custom.secret_key
    else:
        prefix = provider.upper()
        id_key, secret_key = f'{prefix}_CLIENT_ID', f'{prefix}_CLIENT_SECRET'
    return (_config_value(app, id_key) or None, _config_value(app, secret_key) or None)


def configure_oauth(app, **kwargs):
    """Configure OAuth providers.

    ``**kwargs`` is accepted (and ignored) because ``AuthSvc.init_app`` forwards
    its own keyword arguments here; before 0.3.0 any extra keyword passed to
    ``AuthSvc(app, ...)`` crashed startup with a TypeError.
    """
    oauth_clients.init_app(app)

    # Google OAuth
    if is_provider_configured(app, 'google'):
        redirect_uri = app.config.get('GOOGLE_REDIRECT_URI', None)
        client_id, client_secret = get_provider_credentials(app, 'google')

        oauth_clients.register(
            name='google',
            server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
            client_id=client_id,
            client_secret=client_secret,
            client_kwargs={'scope': 'openid profile email'},
            redirect_uri=redirect_uri,
        )

    # Microsoft OAuth
    if is_provider_configured(app, 'microsoft'):
        redirect_uri = app.config.get('MICROSOFT_REDIRECT_URI', None)
        client_id, client_secret = get_provider_credentials(app, 'microsoft')

        oauth_clients.register(
            name='microsoft',
            client_id=client_id,
            client_secret=client_secret,
            authorize_url='https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
            access_token_url='https://login.microsoftonline.com/common/oauth2/v2.0/token',
            client_kwargs={'scope': 'openid profile email'},
            redirect_uri=redirect_uri,
        )
