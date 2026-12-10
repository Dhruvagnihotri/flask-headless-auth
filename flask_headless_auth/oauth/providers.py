"""
flask_headless_auth.oauth.providers
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

OAuth provider configuration.
"""

from authlib.integrations.flask_client import OAuth

oauth_clients = OAuth()

#: Providers this library knows how to log in with, in display order.
SUPPORTED_PROVIDERS = ('google', 'microsoft')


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
    if provider not in SUPPORTED_PROVIDERS:
        return False
    if not app.config.get('AUTHSVC_ENABLE_OAUTH', True):
        return False
    prefix = provider.upper()
    return bool(_config_value(app, f'{prefix}_CLIENT_ID')
                and _config_value(app, f'{prefix}_CLIENT_SECRET'))


def get_provider_status(app):
    """``{'google': bool, 'microsoft': bool}`` for every supported provider."""
    return {name: is_provider_configured(app, name) for name in SUPPORTED_PROVIDERS}


def get_provider_credentials(app, provider):
    """Return ``(client_id, client_secret)`` for ``provider`` from ``app.config``."""
    prefix = provider.upper()
    return (app.config.get(f'{prefix}_CLIENT_ID'),
            app.config.get(f'{prefix}_CLIENT_SECRET'))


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
