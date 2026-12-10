"""
flask_headless_auth.utils.validation
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Input validation shared by registration, profile update and email change.
"""

import re

# Rejects what a naive character-class regex lets through: a leading/trailing
# dot in the local part, or consecutive dots anywhere. Those violate RFC 5321's
# dot-atom rule and transactional-email providers (confirmed with Brevo,
# incident 2026-10-04) reject them at send time with "email is not valid in
# to", AFTER the account exists, leaving the user unable to ever receive a
# verification email. Ported from the standalone flask_headless_auth copy.
EMAIL_PATTERN = re.compile(
    r'^(?!\.)(?!.*\.\.)[A-Za-z0-9._%+-]+(?<!\.)@'
    r'(?!-)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$'
)

#: RFC 5321 limit on a forward path.
MAX_EMAIL_LENGTH = 254


def normalize_email(email):
    """Canonical form used for storage and lookup: stripped and lowercased.

    Non-strings are returned unchanged so callers' own type checks still see
    them. Since 0.3.0 every entry point (register, login, password reset,
    MFA, OAuth, change-email) normalizes before touching the database, and
    ``find_user_by_email`` matches case-insensitively so rows stored with
    mixed case by older versions keep working.
    """
    if isinstance(email, str):
        return email.strip().lower()
    return email


def is_valid_email_format(email) -> bool:
    """Single source of truth for email-format validation (register, profile
    update and change-email all use it, so they can't drift apart)."""
    return (
        isinstance(email, str)
        and 0 < len(email) <= MAX_EMAIL_LENGTH
        and bool(EMAIL_PATTERN.match(email))
    )
