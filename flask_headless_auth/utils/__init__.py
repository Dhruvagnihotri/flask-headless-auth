"""
flask_headless_auth.utils
~~~~~~~~~~~~~~~~~~~

Utility functions and decorators.
"""

from .redirect import validate_redirect_url, get_allowed_redirect_origins, resolve_redirect_url
from .request import is_browser_request
from .validation import is_valid_email_format, normalize_email
from .errors import error_response, error_body

__all__ = [
    'validate_redirect_url', 'get_allowed_redirect_origins', 'resolve_redirect_url',
    'is_browser_request', 'is_valid_email_format', 'normalize_email',
    'error_response', 'error_body',
]

