"""
flask_headless_auth.managers.hooks_manager
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Auth lifecycle hooks -- Supabase Auth Hooks parity.

Supabase provides Auth Hooks that let you customise the auth flow at
specific execution points.  This module gives the same capability to
flask-headless-auth users via simple Python callbacks.

Usage (in your app)::

    from flask_headless_auth import AuthSvc

    auth = AuthSvc()

    # Register hooks BEFORE init_app (or in create_app)
    @auth.hook('before_signup')
    def validate_corporate_email(user_data):
        if not user_data['email'].endswith('@acme.com'):
            raise ValueError('Only corporate emails allowed')

    @auth.hook('after_login')
    def track_login(user):
        analytics.track('login', user_id=user['id'])

    @auth.hook('custom_access_token')
    def add_claims(user, claims):
        claims['tenant_id'] = user.get('tenant_id')
        claims['org_name'] = 'Acme Corp'
        return claims

Available hooks:
    before_signup       (user_data)          -> user_data | raise ValueError
    after_signup        (user)               -> None
    before_login        (credentials)        -> credentials | raise ValueError
    after_login         (user)               -> None
    before_logout       (user_id, claims)    -> None
    after_logout        (user_id)            -> None
    custom_access_token (user, claims)       -> claims (modified)
    before_token_refresh(user, old_claims)   -> None | raise ValueError
    after_token_refresh (user, new_claims)   -> None
    before_password_change(user_id, data)    -> None | raise ValueError
    after_password_change (user_id)          -> None
    before_mfa_verify   (user, token)        -> None | raise ValueError
    after_mfa_verify    (user)               -> None
    on_oauth_login      (user, provider)     -> user (can modify)
    before_oauth_link   (user, provider, profile) -> False to refuse | raise ValueError
    on_oauth_account_takeover(user, provider) -> None
    on_user_created     (user, method)       -> None
    before_role_assign  (user_id, role_id)   -> None | raise ValueError
    after_role_assign   (user_id, role_id)   -> None
    before_email_change (user, new_email)    -> None | raise ValueError
    after_email_change  (user)               -> None
    before_account_delete(user)              -> None | raise ValueError
    after_account_delete (user)              -> None

    Email hooks (app provides the email delivery):
    send_verification_email  (user, token) -> None
    send_password_reset_email(user, token, redirect_url) -> None
    send_welcome_email       (user)        -> None
    send_mfa_code            (user, code)  -> None

    on_oauth_login fires for returning OAuth users only (not on the first,
    account-creating sign-in). A returned dict replaces the user dict.

    before_signup may also RETURN a dict: its keys are applied on top of the
    request body and are always kept (they are server decisions, not client
    input). Keys the hook assigns on the dict it receives are kept too.

    before_oauth_link fires when an OAuth login resolves to an EXISTING account
    that was created by another method (a password signup or a different
    provider) or is not yet email-verified. Return False (or raise ValueError)
    to refuse the sign-in; the browser gets ?error=oauth_link_denied.

    on_oauth_account_takeover fires after an OAuth login claimed an existing
    UNVERIFIED password account: the password was removed, every session was
    revoked and the account was marked verified (the provider proved the
    email belongs to the person signing in).

    on_user_created fires once for every new account, whatever created it:
    method is 'password' for /register and the provider name ('google',
    'microsoft', ...) for OAuth. after_signup keeps its old meaning (local
    /register only).
"""

import logging

logger = logging.getLogger(__name__)


class HooksManager:
    """
    Registry for auth lifecycle hooks.

    All hooks are **fire-and-forget safe** by default.  If a hook raises
    an exception:
    - ``before_*`` hooks: the exception propagates (blocks the action)
    - ``after_*`` / ``on_*`` hooks: the exception is logged and swallowed
    - ``custom_access_token``: the exception is logged, original claims used

    This matches Supabase's behaviour where "before" hooks can reject an
    action, but "after" hooks cannot break the flow.
    """

    # Hooks where exceptions should propagate (block the action)
    BLOCKING_HOOKS = frozenset({
        'before_signup',
        'before_login',
        'before_password_change',
        'before_mfa_verify',
        'before_token_refresh',
        'before_role_assign',
        'before_email_change',
        'before_account_delete',
        'before_oauth_link',
    })

    # Hook that returns modified data
    TRANSFORM_HOOKS = frozenset({
        'custom_access_token',
        'on_oauth_login',
        'before_signup',
    })

    # Hooks whose callbacks vote: any callback returning False means "no".
    PREDICATE_HOOKS = frozenset({
        'before_oauth_link',
    })

    # Email hooks: the app sends the actual emails.
    # send_verification_email:      (user_dict, token)
    # send_password_reset_email:    (user_dict, token, redirect_url|None)
    #   redirect_url is None or a URL whose origin passed the redirect
    #   allowlist (utils.redirect.validate_redirect_url). Rejected values
    #   arrive as None so the hook can fall back to its default URL.
    # send_welcome_email:           (user_dict)
    # send_mfa_code:                (user_dict, code)
    EMAIL_HOOKS = frozenset({
        'send_verification_email',
        'send_password_reset_email',
        'send_welcome_email',
        'send_mfa_code',
    })

    ALL_HOOKS = frozenset({
        'before_signup', 'after_signup',
        'before_login', 'after_login',
        'before_logout', 'after_logout',
        'custom_access_token',
        'before_token_refresh', 'after_token_refresh',
        'before_password_change', 'after_password_change',
        'before_mfa_verify', 'after_mfa_verify',
        'on_oauth_login',
        'before_oauth_link', 'on_oauth_account_takeover',
        'on_user_created',
        'before_role_assign', 'after_role_assign',
        'before_email_change', 'after_email_change',
        'before_account_delete', 'after_account_delete',
        # Email hooks (delivery delegated to the consuming app)
        'send_verification_email',
        'send_password_reset_email',
        'send_welcome_email',
        'send_mfa_code',
    })

    def __init__(self):
        self._hooks = {name: [] for name in self.ALL_HOOKS}

    def register(self, hook_name, fn):
        """
        Register a callback for a hook.

        Args:
            hook_name: One of the supported hook names
            fn: Callable to invoke when the hook fires

        Raises:
            ValueError: If hook_name is not recognised
        """
        if hook_name not in self.ALL_HOOKS:
            raise ValueError(
                f"Unknown hook '{hook_name}'. Available hooks: {sorted(self.ALL_HOOKS)}"
            )
        self._hooks[hook_name].append(fn)
        logger.debug(f"Registered hook: {hook_name} -> {fn.__name__}")

    def fire(self, hook_name, *args, **kwargs):
        """
        Execute all callbacks registered for a hook.

        For blocking hooks (before_*): exceptions propagate.
        For transform hooks (custom_access_token, on_oauth_login):
            the last return value is used.
        For after/on hooks: exceptions are logged and swallowed.

        Returns:
            For transform hooks: the (potentially modified) result
            For other hooks: None
        """
        callbacks = self._hooks.get(hook_name, [])
        if not callbacks:
            return kwargs.get('default_return')

        is_blocking = hook_name in self.BLOCKING_HOOKS
        is_transform = hook_name in self.TRANSFORM_HOOKS

        result = kwargs.pop('default_return', None)

        for fn in callbacks:
            try:
                ret = fn(*args, **kwargs)
                if is_transform and ret is not None:
                    result = ret
            except Exception as exc:
                if is_blocking:
                    # Let before_* hooks block the action
                    raise
                else:
                    # after_* hooks: log and continue
                    logger.warning(
                        f"Auth hook '{hook_name}' ({fn.__name__}) failed (non-fatal): {exc}"
                    )

        return result if is_transform else None

    def fire_predicate(self, hook_name, *args, **kwargs):
        """Run a voting hook. False if any callback returned False.

        Exceptions propagate for blocking hooks (callers treat them as a no).
        Returns True when no callback is registered.
        """
        allowed = True
        for fn in self._hooks.get(hook_name, []):
            try:
                if fn(*args, **kwargs) is False:
                    allowed = False
            except Exception as exc:
                if hook_name in self.BLOCKING_HOOKS:
                    raise
                logger.warning(
                    f"Auth hook '{hook_name}' ({fn.__name__}) failed (non-fatal): {exc}")
        return allowed

    def has_hooks(self, hook_name):
        """Check if any callbacks are registered for a hook."""
        return bool(self._hooks.get(hook_name))

    def clear(self, hook_name=None):
        """Clear hooks (all or specific)."""
        if hook_name:
            self._hooks[hook_name] = []
        else:
            self._hooks = {name: [] for name in self.ALL_HOOKS}
