from datetime import datetime, timedelta
from flask_headless_auth.interfaces import UserDataAccess
from flask import jsonify, current_app
from flask_headless_auth.managers.user_manager import UserManager
from flask_headless_auth.managers.token_manager import TokenManager
from flask_headless_auth.managers.oauth_manager import OAuthManager
import logging

logger = logging.getLogger(__name__)


class AuthManager:
    def __init__(self, user_data_access: UserDataAccess, cache=None,
                 blueprint_name='authsvc', post_login_redirect_url='http://localhost:3000'):
        self.user_data_access = user_data_access
        self.cache = cache  # Cache is optional
        self.user_manager = UserManager(user_data_access, cache=cache)
        self.token_manager = TokenManager(user_data_access, cache=cache)
        self.oauth_manager = OAuthManager(
            user_data_access, 
            blueprint_name=blueprint_name,
            post_login_redirect_url=post_login_redirect_url
        )

    # User registration and updates are delegated to the user manager
    def register_user_authsvc(self, user_data):
        """
        Register user and auto-login with dual-token delivery.
        Returns tokens in both response body AND cookies.
        """
        logger.debug(f"Starting registration for user: {user_data.get('email', 'unknown')}")
        result = self.user_manager.register_user(user_data)
        logger.debug(f"Registration result type: {type(result)}")
        
        # If registration was successful, generate tokens for auto-login
        if isinstance(result, dict) and result.get('status') == 201 and result.get('user'):
            logger.info(f"Registration successful, generating tokens for user: {result['user']['email']}")
            user = result['user']
            
            # Generate tokens using dual-delivery pattern (body + cookies)
            # Pass signup action so the auto-created session is logged correctly
            token_response = self.token_manager.generate_token_and_set_cookies(
                user, audit_action='user.signup')
            logger.debug("Token response generated with dual-delivery")
            
            # Get the response data and merge with registration message
            response_data = token_response.get_json()
            response_data['message'] = result['message']
            
            # Create new response with updated data
            from flask import make_response, jsonify
            new_response = make_response(jsonify(response_data), 201)
            
            # Copy ALL Set-Cookie headers from token response (critical for dual-delivery)
            for header_name, header_value in token_response.headers:
                if header_name.lower() == 'set-cookie':
                    new_response.headers.add('Set-Cookie', header_value)
            
            logger.debug("Final response created with tokens in body + cookies")
            return new_response
        
        # If registration failed or returned different format, return as-is
        logger.warning("Registration failed or unexpected format")
        return result

    def update_user_authsvc(self, user_id, user_data):
        return self.user_manager.update_user(user_id, user_data)

    def change_email_authsvc(self, current_email, new_email, password=None):
        return self.user_manager.change_email(current_email, new_email, password)

    def delete_account_authsvc(self, current_email, password=None):
        return self.user_manager.delete_account(current_email, password)

    # Login and token management are delegated to the token manager
    def login_user_authsvc(self, user_data):
        return self.user_manager.login_user(user_data)

    def generate_token_and_set_cookies(self, user, audit_action=None):
        return self.token_manager.generate_token_and_set_cookies(
            user, audit_action=audit_action)
    
    def generate_token_and_redirect(self, user, redirect_uri):
        return self.token_manager.generate_token_and_redirect(user, redirect_uri)

    def refresh_token_and_set_cookies(self, user):
        return self.token_manager.refresh_token_and_set_cookies(user)

    def blacklist_token_authsvc(self):
        return self.token_manager.blacklist_token_authsvc()

    def verify_mfa_authsvc(self, user, token):
        return self.token_manager.verify_mfa_authsvc(user, token)

    # OAuth management is handled by the OAuth manager
    def google_login_authsvc(self):
        return self.oauth_manager.google_login()

    def google_callback_authsvc(self):
        # Returns user, redirect_uri (cookies detected via header in route)
        return self.oauth_manager.google_callback()

    def microsoft_login_authsvc(self):
        return self.oauth_manager.microsoft_login()

    def microsoft_callback_authsvc(self):
        return self.oauth_manager.microsoft_callback()

    def custom_oauth_login_authsvc(self, provider):
        return self.oauth_manager.custom_login(provider)

    def custom_oauth_callback_authsvc(self, provider):
        return self.oauth_manager.custom_callback(provider)

    # Password reset is still a user-related task
    def request_password_reset_authsvc(self, email, redirect_url=None):
        return self.user_manager.request_password_reset(email, redirect_url=redirect_url)

    def reset_password_authsvc(self, token, new_password):
        return self.user_manager.reset_password(token, new_password)

    def confirm_email(self, token):
        return self.user_manager.confirm_email(token)

    # OAuth one-time code exchange (AUTHSVC_OAUTH_TOKEN_TRANSPORT='code')
    def exchange_oauth_code(self, code):
        return self.token_manager.exchange_oauth_code(code)

    # ------------------------------------------------------------------
    # MFA (email/SMS one-time code; delivery via the send_mfa_code hook)
    # ------------------------------------------------------------------

    def start_mfa_challenge(self, user):
        """Create a one-time MFA code for ``user`` and hand it to send_mfa_code.

        Responds ``{mfa_required: true, mfa_ticket, message}``. The client
        sends the ticket back to /verify-mfa with the code (0.3.0; the legacy
        ``email`` field still works there).

        Before 0.3.0 /login answered "MFA token sent" for mfa_enabled users
        without ever creating or sending a code, so those users could never
        finish logging in.
        """
        from flask_headless_auth.managers.mfa import start_challenge, MFANotConfigured
        try:
            ticket = start_challenge(self.user_data_access, user)
        except MFANotConfigured:
            return jsonify({
                'error': 'MFA delivery not configured. Register a send_mfa_code hook.',
                'error_code': 'MFA_NOT_CONFIGURED',
                'code': 'mfa_not_configured',
                'message': 'Two-factor sign-in is not available right now.',
            }), 501
        return jsonify({
            'message': 'MFA token sent to your registered contact',
            'mfa_required': True,
            'mfa_ticket': ticket,
        }), 200

    def complete_mfa_challenge(self, email, token, mfa_ticket=None):
        """Verify an MFA code and, on success, issue tokens like /login.

        The user is identified by ``mfa_ticket`` when given (0.3.0), else by
        the legacy ``email`` field.
        """
        from flask_headless_auth.managers.mfa import read_mfa_ticket
        from flask_headless_auth.utils.validation import normalize_email
        invalid = (jsonify({
            'error': 'Invalid MFA token',
            'code': 'invalid_mfa_token',
            'message': 'The verification code is invalid or has expired.',
        }), 400)
        if isinstance(token, (int,)) and not isinstance(token, bool):
            token = str(token)
        if not isinstance(token, str) or not token.strip():
            return invalid

        if mfa_ticket is not None:
            user_id = read_mfa_ticket(mfa_ticket)
            if user_id is None:
                return jsonify({
                    'error': 'mfa_ticket_invalid',
                    'code': 'mfa_ticket_invalid',
                    'message': 'Your verification session has expired. Please sign in again.',
                }), 400
            user = self.user_data_access.get_user_by_id(user_id)
        else:
            if not isinstance(email, str) or not email:
                return invalid
            user = self.user_data_access.find_user_by_email(normalize_email(email))
        if not user:
            # Same answer as a wrong code: no account enumeration.
            return invalid
        if not user.get('is_active', True):
            return jsonify({
                'error': 'Your account has been deactivated. Contact your administrator.',
                'error_code': 'ACCOUNT_DEACTIVATED',
            }), 403

        hooks = self.user_manager._get_hooks()
        if hooks and hooks.has_hooks('before_mfa_verify'):
            try:
                hooks.fire('before_mfa_verify', user, token)
            except ValueError as exc:
                return jsonify({'error': str(exc)}), 400

        if not self.verify_mfa_authsvc(user, token.strip()):
            self._record_mfa_failure(user)
            return invalid

        if hooks and hooks.has_hooks('after_mfa_verify'):
            hooks.fire('after_mfa_verify', user)
        return self.generate_token_and_set_cookies(user, audit_action='user.mfa_verified')

    def _record_mfa_failure(self, user):
        """Cap guesses per code: after AUTHSVC_MFA_MAX_ATTEMPTS failures inside
        the code lifetime every outstanding code is destroyed (a 6-digit code
        with unlimited guesses is brute-forceable). Without the audit log to
        count failures, one wrong guess burns the code."""
        from flask_headless_auth.managers.user_manager import _get_audit_manager
        invalidate = getattr(self.user_data_access, 'invalidate_mfa_tokens', None)
        audit_mgr = _get_audit_manager()
        max_attempts = int(current_app.config.get('AUTHSVC_MFA_MAX_ATTEMPTS', 5))
        exhausted = True
        if audit_mgr:
            audit_mgr.log_event(action='user.mfa_failed', user_id=user['id'], success=False)
            try:
                ttl = int(current_app.config.get('AUTHSVC_MFA_CODE_TTL', 300))
                cutoff = datetime.utcnow() - timedelta(seconds=ttl)
                failures = audit_mgr.AuditLog.query.filter(
                    audit_mgr.AuditLog.action == 'user.mfa_failed',
                    audit_mgr.AuditLog.actor_user_id == user['id'],
                    audit_mgr.AuditLog.timestamp >= cutoff,
                ).count()
                exhausted = failures >= max_attempts
            except Exception:
                exhausted = True
        if exhausted and invalidate is not None:
            try:
                invalidate(user['id'])
            except Exception:
                try:
                    self.user_data_access.db.session.rollback()
                except Exception:
                    pass
