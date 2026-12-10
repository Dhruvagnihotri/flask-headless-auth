"""
flask_headless_auth.routes.auth
~~~~~~~~~~~~~~~~~~~~~~~~~~

Authentication routes blueprint.
"""

import logging
from flask import Blueprint, request, jsonify, make_response, Response, current_app
from flask_jwt_extended import jwt_required, get_jwt_identity, unset_jwt_cookies, get_jwt
from flask_headless_auth.managers import AuthManager
from flask_headless_auth.data_access import SQLAlchemyUserRepository
from flask_headless_auth.oauth.providers import SUPPORTED_PROVIDERS, get_provider_status
from flask_headless_auth.managers.oauth_manager import build_error_redirect

# Initialize logger
logger = logging.getLogger(__name__)

# Default cache key prefix for user data (documented for apps that need to invalidate)
# Apps can use: cache.delete(f"{cache_key_prefix}{email}")
DEFAULT_CACHE_KEY_PREFIX = "user_"

# NOTE: Do NOT create module-level cache here!
# Cache is passed as parameter to create_auth_blueprint() from the app.
# This ensures app and package use the SAME cache instance.


def create_auth_blueprint(user_model, blacklisted_token_model, mfa_token_model,
                          password_reset_token_model, user_activity_log_model,
                          cache=None, blueprint_name='authsvc',
                          post_login_redirect_url='http://localhost:3000',
                          cache_key_prefix=None):
    """
    Create and return the auth blueprint.
    
    Args:
        user_model: User model class
        blacklisted_token_model: BlacklistedToken model class
        mfa_token_model: MFAToken model class
        password_reset_token_model: PasswordResetToken model class
        user_activity_log_model: UserActivityLog model class
        cache: Optional cache instance for performance optimization
        blueprint_name: Name for the blueprint
        post_login_redirect_url: Default frontend URL for OAuth redirects
        cache_key_prefix: Prefix for cache keys (default: 'user_'). 
                          Use app-specific prefix in monorepo: 'brakit_user_', 'pdfwhiz_user_'
    """
    # Use provided prefix or default
    cache_key_prefix = cache_key_prefix or DEFAULT_CACHE_KEY_PREFIX
    
    # Initialize the Blueprint for the auth service
    authsvc = Blueprint(blueprint_name, __name__)
    
    # Initialize the data access layer with model classes
    user_data_access = SQLAlchemyUserRepository(
        user_model=user_model,
        blacklisted_token_model=blacklisted_token_model,
        mfa_token_model=mfa_token_model,
        password_reset_token_model=password_reset_token_model,
        user_activity_log_model=user_activity_log_model
    )
    auth_manager = AuthManager(
        user_data_access, 
        cache=cache, 
        blueprint_name=blueprint_name,
        post_login_redirect_url=post_login_redirect_url
    )

    def _json_body():
        """Request JSON as a dict ({} for a missing/invalid/non-object body)."""
        data = request.get_json(silent=True)
        return data if isinstance(data, (dict, list)) else {}

    # Email/Password Registration
    @authsvc.route('/register', methods=['POST'])
    def register_authsvc():
        return auth_manager.register_user_authsvc(_json_body())
    
    # Email/Password Login Route
    @authsvc.route('/login', methods=['POST'])
    def login_authsvc():
        user_data = _json_body()
        if not isinstance(user_data, dict):
            user_data = {}
        result = auth_manager.login_user_authsvc(user_data)
        
        if result.get('error'):
            return jsonify(result), result.get('status', 401)
        
        user = result['user']
    
        # Multi-Factor Authentication: issue a one-time code, delivered by the
        # app's send_mfa_code hook, and finish the login on /verify-mfa.
        if user.get("mfa_enabled", False):
            return auth_manager.start_mfa_challenge(user)
    
        # Generate tokens and set them as HttpOnly cookies
        # Cookie detection is centralized in TokenManager.are_cookies_allowed()
        return auth_manager.generate_token_and_set_cookies(user)
    
    def _oauth_callback(provider_callback):
        user, redirect_uri = provider_callback()
        if isinstance(user, dict) and 'error' in user:
            # Never a 500: send the browser back to the (validated) frontend
            # with ?error=<code>, the same channel the success path uses.
            return build_error_redirect(
                user.get('redirect_uri') or post_login_redirect_url, user['error'])
        return auth_manager.generate_token_and_redirect(user, redirect_uri)

    # Public: which OAuth providers are usable (frontends hide the others).
    @authsvc.route('/oauth/providers', methods=['GET'])
    def oauth_providers_authsvc():
        providers = get_provider_status(current_app)
        response = make_response(jsonify({
            'providers': providers,
            'enabled': [name for name in SUPPORTED_PROVIDERS if providers[name]],
        }), 200)
        response.headers['Cache-Control'] = 'public, max-age=60'
        return response

    # Trade a one-time OAuth code (AUTHSVC_OAUTH_TOKEN_TRANSPORT='code') for
    # tokens. Same delivery rules, CSRF treatment and rate limits as /login.
    @authsvc.route('/oauth/exchange', methods=['POST'])
    def oauth_exchange_authsvc():
        data = _json_body()
        code = data.get('code') if isinstance(data, dict) else None
        return auth_manager.exchange_oauth_code(code)

    # Google SSO Login
    @authsvc.route('/login/google', methods=['GET'])
    def login_google_authsvc():
        return auth_manager.google_login_authsvc()
    
    # Google SSO Callback
    @authsvc.route('/auth/google/callback', methods=['GET'])
    def google_callback_authsvc():
        """
        Google OAuth callback. Token delivery follows AUTHSVC_TOKEN_DELIVERY
        and AUTHSVC_OAUTH_TOKEN_TRANSPORT; failures redirect with ?error=.
        """
        return _oauth_callback(auth_manager.google_callback_authsvc)
    
    # Microsoft SSO Login
    @authsvc.route('/login/microsoft', methods=['GET'])
    def login_microsoft_authsvc():
        return auth_manager.microsoft_login_authsvc()
    
    # Microsoft SSO Callback
    @authsvc.route('/auth/microsoft/callback', methods=['GET'])
    def microsoft_callback_authsvc():
        """
        Microsoft OAuth callback. Same delivery rules as the Google callback.
        """
        return _oauth_callback(auth_manager.microsoft_callback_authsvc)
    
    # Verify MFA Token
    @authsvc.route('/verify-mfa', methods=['POST'])
    def verify_mfa_authsvc():
        data = _json_body()
        data = data if isinstance(data, dict) else {}
        return auth_manager.complete_mfa_challenge(data.get('email'), data.get('token'))
    
    # Request Password Reset
    @authsvc.route('/request-password-reset', methods=['POST'])
    def request_password_reset_authsvc():
        data = _json_body()
        data = data if isinstance(data, dict) else {}
        email = data.get('email')
        # Client supplied: validated against the redirect allowlist inside
        # request_password_reset before any hook sees it.
        redirect_url = data.get('redirect_url')
        return auth_manager.request_password_reset_authsvc(email, redirect_url=redirect_url)

    # Complete Password Reset (submit token + new password)
    @authsvc.route('/reset-password/<token>', methods=['POST'])
    def reset_password_authsvc(token):
        data = _json_body()
        new_password = data.get('password') if isinstance(data, dict) else None
        if not new_password:
            return jsonify({'error': 'New password is required'}), 400
        return auth_manager.reset_password_authsvc(token, new_password)

    # Access Protected Route
    @authsvc.route('/protected', methods=['GET'])
    @jwt_required()
    def protected_authsvc():
        current_user_email = get_jwt_identity()  # string
        claims = get_jwt()  # dict with 'id', 'role', etc.
        return jsonify({
            "msg": f"Welcome, {current_user_email}!",
            "user_id": claims.get("id"),
            "role": claims.get("role")
        }), 200
    
    # Refresh Token Endpoint
    @authsvc.route('/token/refresh', methods=['POST'])
    @jwt_required(refresh=True)
    def refresh():
        identity = None  # set inside try; keeps the except block's log line safe if get_jwt_identity() itself raises
        try:
            identity = get_jwt_identity()  # string (email)
            user = user_data_access.find_user_by_email(identity)
            if not user or not user.get('is_active', True):
                # Deleted, renamed (email changed) or banned account: a still
                # cryptographically valid refresh token must not mint new
                # tokens (used to be a 500 for deleted users, and a silent
                # success for banned ones when audit/session tracking is off).
                response = make_response(jsonify({
                    'error': 'Session is no longer valid. Please log in again.',
                    'error_code': 'SESSION_INACTIVE',
                }), 401)
                unset_jwt_cookies(response)
                return response
            return auth_manager.refresh_token_and_set_cookies(user)
        except Exception as e:
            logger.error("Error refreshing token for identity=%r: %s", identity, e, exc_info=True)
            return jsonify({'error': 'Error refreshing token'}), 500
    
    # Logout and Blacklist Token
    @authsvc.route('/logout', methods=['POST'])
    @jwt_required()
    def logout_authsvc():
        current_user_email = get_jwt_identity()  # string (email)
        auth_manager.blacklist_token_authsvc()
        if cache:
            cache.delete(f"{cache_key_prefix}{current_user_email}")
        response = make_response(jsonify({"msg": "Successfully logged out"}))
        unset_jwt_cookies(response)
        return response
    
    # Check Authentication Route
    @authsvc.route('/check-auth', methods=['GET'])
    @jwt_required()  # Requires the user to be authenticated
    def check_auth():
        try:
            current_user_email = get_jwt_identity()  # string (email)
            claims = get_jwt()
            
            return jsonify({
                "msg": "User is authenticated",
                "user": {
                    "email": current_user_email,
                    "id": claims.get("id"),
                    "role": claims.get("role")
                }
            }), 200
        except Exception as e:
            logger.error("Error in check-auth: %s", e, exc_info=True)
            return jsonify({"error": "Error checking authentication"}), 500
    
    # Get Logged-In User Details
    @authsvc.route('/user/@me', methods=['GET'])
    @jwt_required()  # Requires the user to be authenticated
    def get_logged_in_user():
        """
        Get current user details.
        
        Uses composable serialization pattern:
        1. Tries user.to_dict() first (for apps using multiple packages)
        2. Falls back to user.to_auth_dict() (auth fields only)
        3. Last resort: hardcoded fields
        
        This allows apps to combine multiple package mixins (auth + payments + custom)
        without modifying this route.
        
        Caching: Controlled by AUTHSVC_CACHE_USER_DATA config (default: False).
        When enabled, user data is cached for AUTHSVC_CACHE_TIMEOUT seconds.
        Applications should invalidate cache when user data changes externally
        (e.g., via webhook callbacks) using their application-level cache.
        """
        try:
            current_user_email = get_jwt_identity()  # string (email)
            
            # Check if caching is enabled (application controls this)
            cache_enabled = current_app.config.get('AUTHSVC_CACHE_USER_DATA', False)
            cache_timeout = current_app.config.get('AUTHSVC_CACHE_TIMEOUT', 300)
            
            # Try cache first if enabled
            if cache_enabled and cache:
                cached_user = cache.get(f"{cache_key_prefix}{current_user_email}")
                if cached_user:
                    return jsonify({"user": cached_user}), 200
            
            user_dict = user_data_access.find_user_by_email(current_user_email)
            if not user_dict:
                return jsonify({"error": "User not found"}), 404
            
            # Get the actual model instance if available
            # This allows us to call to_dict() methods
            try:
                from flask_headless_auth.extensions import get_db
                db = get_db()
                # Repository stores model as self.User
                user_model_class = user_data_access.User
                user_obj = user_model_class.query.filter_by(email=current_user_email).first()
                
                if user_obj:
                    # Try to_dict() first (app may have overridden it to combine packages)
                    if hasattr(user_obj, 'to_dict') and callable(user_obj.to_dict):
                        user_details = user_obj.to_dict()
                    elif hasattr(user_obj, 'to_auth_dict') and callable(user_obj.to_auth_dict):
                        user_details = user_obj.to_auth_dict()
                    else:
                        # Fallback to manual dict
                        user_details = user_dict
                else:
                    # No model object, use dict
                    user_details = user_dict
                    
            except Exception as e:
                # If model access fails, pass through whatever find_user_by_email returned.
                # The repository's find_user_by_email already calls to_dict() (if available),
                # so user_dict should contain all app-specific fields.
                logger.warning(f"Could not access user model, using dict: {e}")
                user_details = dict(user_dict)
            
            # Auto-resolve role_name if role_id is present but role_name is missing
            if user_details.get('role_id') and not user_details.get('role_name'):
                try:
                    authsvc = current_app.extensions.get('authsvc')
                    if authsvc and hasattr(authsvc, 'role_model'):
                        role_obj = authsvc.role_model.query.get(user_details['role_id'])
                        if role_obj:
                            user_details['role_name'] = role_obj.name
                except Exception:
                    pass  # Non-critical: role_name is a convenience field

            # Cache if enabled
            if cache_enabled and cache:
                cache.set(f"{cache_key_prefix}{current_user_email}", user_details, timeout=cache_timeout)
            
            return jsonify({"user": user_details}), 200
            
        except Exception as e:
            logger.error("Error fetching logged-in user details: %s", e, exc_info=True)
            return jsonify({"error": "Error fetching user details"}), 500
    
    # Update User Route
    @authsvc.route('/update_user', methods=['POST'])
    @jwt_required()
    def update_user():
        current_user_email = get_jwt_identity()  # string (email)
        user_data = _json_body()
        response = auth_manager.update_user_authsvc(current_user_email, user_data)
        if cache:
            cache.delete(f"{cache_key_prefix}{current_user_email}")
        return response
    
    # Change Email Route
    @authsvc.route('/change-email', methods=['POST'])
    @jwt_required()
    def change_email():
        current_user_email = get_jwt_identity()  # string (email)
        data = request.get_json(silent=True) or {}
        new_email = data.get('new_email') or data.get('email')
        password = data.get('password') or data.get('current_password')

        response, status = auth_manager.change_email_authsvc(
            current_user_email, new_email, password)

        # On success the JWT identity (old email) is now stale, so reissue
        # tokens bound to the new email so subsequent requests authenticate.
        if status == 200:
            body = response.get_json()
            updated_user = body.get('user')
            if cache:
                cache.delete(f"{cache_key_prefix}{current_user_email}")
            if updated_user:
                token_response = auth_manager.generate_token_and_set_cookies(
                    updated_user, audit_action='user.email_change')
                token_body = token_response.get_json()
                token_body['message'] = body.get('message')
                token_body['user'] = updated_user
                new_response = make_response(jsonify(token_body), 200)
                for header_name, header_value in token_response.headers:
                    if header_name.lower() == 'set-cookie':
                        new_response.headers.add('Set-Cookie', header_value)
                return new_response
        return response, status

    # Delete Account Route
    @authsvc.route('/delete-account', methods=['POST'])
    @jwt_required()
    def delete_account():
        # CSRF guard: auth cookies may be SameSite=None and OAuth-only users
        # need no password here, so a cross-site <form> POST (which can't set
        # Content-Type: application/json without a CORS preflight) used to be
        # enough to delete their account. Require a JSON request.
        if not request.is_json:
            return jsonify({'error': 'Content-Type must be application/json'}), 415
        current_user_email = get_jwt_identity()  # string (email)
        data = request.get_json(silent=True) or {}
        password = data.get('password') or data.get('current_password')

        response, status = auth_manager.delete_account_authsvc(
            current_user_email, password)

        if status == 200:
            body = response.get_json()
            # Best-effort: blacklist current token + clear cache, then
            # unset auth cookies so the browser session ends cleanly.
            try:
                auth_manager.blacklist_token_authsvc()
            except Exception as e:
                logger.warning(f"Failed to blacklist token on account delete: {e}")
            if cache:
                cache.delete(f"{cache_key_prefix}{current_user_email}")
            final_response = make_response(jsonify(body), 200)
            unset_jwt_cookies(final_response)
            return final_response
        return response, status

    @authsvc.route('/confirm/<token>', methods=['GET'])
    def confirm_email(token):
        result = auth_manager.confirm_email(token)
        # If it's not a Response object, handle it as before
        if isinstance(result, tuple):
            response, status_code = result
        else:
            response = result
            status_code = result.get('status', 200)
    
        if status_code == 200:
            response_data = response.get_json()
            user_email = response_data.get('user', {}).get('email')
            if user_email and cache:
                cache.delete(f"{cache_key_prefix}{user_email}")
        
        if isinstance(result, tuple):
            return result
        
        return jsonify(response), status_code
    
    @authsvc.route('/resend-verification-email', methods=['POST'])
    @jwt_required()
    def resend_verification_email():
        current_user_email = get_jwt_identity()
        user = user_data_access.find_user_by_email(current_user_email)
        if not user:
            return jsonify({'error': 'User not found'}), 404
        if user['is_verified']:
            return jsonify({'message': 'User is already verified'}), 200
        try:
            authsvc_ext = current_app.extensions.get('authsvc')
            hooks = authsvc_ext.hooks if authsvc_ext else None
            if hooks and hooks.has_hooks('send_verification_email'):
                from flask_headless_auth.managers.verification_token import generate_confirmation_token
                token = generate_confirmation_token(user['email'])
                hooks.fire('send_verification_email', user, token)
                user_data_access.log_user_activity(user['id'], "Verification email resent")
                return jsonify({'message': 'Verification email sent successfully'}), 200
            else:
                return jsonify({'error': 'Email sending not configured. Register a send_verification_email hook.'}), 501
        except Exception as e:
            logger.error(f"Error sending verification email: {e}")
            return jsonify({'error': 'Failed to send verification email'}), 500
    
    # Upload Profile Picture
    @authsvc.route('/upload-profile-picture', methods=['POST'])
    @jwt_required()
    def upload_profile_picture():
        try:
            current_user_email = get_jwt_identity()
            user = user_data_access.find_user_by_email(current_user_email)
    
            if not user:
                return jsonify({'error': 'User not found'}), 404
    
            # Check if file was uploaded
            if 'profile_picture' not in request.files:
                return jsonify({'error': 'No file uploaded'}), 400
    
            file = request.files['profile_picture']
    
            if file.filename == '':
                return jsonify({'error': 'No file selected'}), 400
    
            # Security: Sanitize filename to prevent path traversal
            import os
            import re
            safe_filename = re.sub(r'[^a-zA-Z0-9._-]', '', file.filename or 'image')
    
            # Validate file type more securely
            allowed_extensions = {'png', 'jpg', 'jpeg', 'gif', 'webp'}
            allowed_mime_types = {
                'image/png', 'image/jpeg', 'image/jpg',
                'image/gif', 'image/webp'
            }
    
            file_extension = None
            if '.' in safe_filename:
                file_extension = safe_filename.rsplit('.', 1)[1].lower()
    
            # Check both extension and MIME type for security
            if (not file_extension or
                file_extension not in allowed_extensions or
                file.mimetype not in allowed_mime_types):
                return jsonify({'error': 'Invalid file type. Please upload a valid image (PNG, JPG, GIF, WebP).'}), 400
    
            # Validate file size (5MB limit)
            file.seek(0, 2)  # Seek to end
            size = file.tell()  # Get position (file size)
            file.seek(0)  # Reset to beginning
    
            if size > 5 * 1024 * 1024:  # 5MB in bytes
                return jsonify({'error': 'File too large. Maximum size is 5MB.'}), 400
    
            # Additional security: Check for minimum file size (to prevent empty files)
            if size < 100:  # 100 bytes minimum
                return jsonify({'error': 'File too small. Please upload a valid image.'}), 400
    
            # Rate limiting check (optional: implement if needed)
            # You could add Redis-based rate limiting here
    
            # TODO: Implement actual file storage (AWS S3, local storage, etc.)
            # For now, we'll return a placeholder URL
            # In production, you would:
            # 1. Scan the file for malware
            # 2. Process/optimize the image
            # 3. Store in secure location (S3, CDN)
            # 4. Generate secure URLs
    
            import uuid
            import hashlib
    
            # Generate secure unique filename
            file_hash = hashlib.md5(f"{user['id']}{uuid.uuid4().hex}".encode()).hexdigest()
            unique_filename = f"{file_hash}.{file_extension}"
    
            # For now, just return a mock URL - in production you'd save to storage
            profile_picture_url = f"/uploads/profiles/{unique_filename}"
    
            # Update user's profile picture URL in database
            update_result = auth_manager.update_user_authsvc(current_user_email, {
                'profile_picture_url': profile_picture_url
            })
    
            # Clear user cache
            if cache:
                cache.delete(f"{cache_key_prefix}{current_user_email}")
    
            # Log the activity for security audit
            user_data_access.log_user_activity(user['id'], "Profile picture uploaded")
    
            return jsonify({
                'message': 'Profile picture uploaded successfully',
                'profile_picture_url': profile_picture_url
            }), 200
    
        except Exception as e:
            logger.error("Error uploading profile picture: %s", e)
            # Log the error for security monitoring
            user_data_access.log_user_activity(user.get('id') if 'user' in locals() else None,
                                             f"Profile picture upload failed: {str(e)}")
            return jsonify({'error': 'Failed to upload profile picture'}), 500
    

    return authsvc
