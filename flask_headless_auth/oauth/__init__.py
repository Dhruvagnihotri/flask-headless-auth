"""
flask_headless_auth.oauth
~~~~~~~~~~~~~~~~~~~

OAuth provider integration.
"""

from .providers import (
    oauth_clients, configure_oauth, SUPPORTED_PROVIDERS,
    is_provider_configured, get_provider_status,
)

__all__ = [
    'oauth_clients', 'configure_oauth', 'SUPPORTED_PROVIDERS',
    'is_provider_configured', 'get_provider_status',
]

