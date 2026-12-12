from flask import jsonify, current_app, request
from datetime import datetime, timedelta
from sqlalchemy.exc import IntegrityError
import uuid
import logging
from flask_headless_auth.interfaces import UserDataAccess
from flask_headless_auth.utils.validation import (  # noqa: F401 (EMAIL_PATTERN re-exported)
    EMAIL_PATTERN, is_valid_email_format, normalize_email,
)
from flask_headless_auth.utils.redirect import validate_redirect_url

logger = logging.getLogger(__name__)

#: Profile fields a user may change about themselves via POST /update_user
#: when AUTHSVC_USER_UPDATABLE_FIELDS is not configured. Anything else (role_id,
#: is_verified, provider, billing/quota/tenant columns an app adds to its own
#: User model, ...) is silently ignored. Before 0.3.0 this was a denylist, so
#: every app-specific column was user-writable.
DEFAULT_USER_UPDATABLE_FIELDS = frozenset({
    'first_name', 'last_name', 'phone_number', 'phone', 'date_of_birth',
    'profile_picture_url', 'profile_picture', 'bio', 'occupation',
    'address', 'city', 'state', 'country', 'zip_code',
})

#: Never writable through /update_user, even if an app lists them in
#: AUTHSVC_USER_UPDATABLE_FIELDS (they have dedicated, verified flows).
NEVER_USER_UPDATABLE_FIELDS = frozenset({
    'id', 'email', 'password_hash', 'role_id', 'role', 'provider',
    'is_verified', 'is_active', 'mfa_enabled', 'created_at', 'updated_at',
    'last_login_at', 'kyc_status', 'tenant_id',
})


def _config_field_set(key):
    value = current_app.config.get(key)
    if not value:
        return set()
    if isinstance(value, str):
        return {f.strip() for f in value.split(',') if f.strip()}
    return {f for f in value if isinstance(f, str)}


def _user_updatable_fields():
    """Fields a user may write about themselves (/update_user and /register).

    AUTHSVC_USER_UPDATABLE_FIELDS replaces the built-in list;
    AUTHSVC_USER_EXTRA_UPDATABLE_FIELDS (0.3.0) adds to whichever list is in
    effect. NEVER_USER_UPDATABLE_FIELDS always wins.
    """
    configured = current_app.config.get('AUTHSVC_USER_UPDATABLE_FIELDS')
    fields = set(configured) if configured else set(DEFAULT_USER_UPDATABLE_FIELDS)
    fields |= _config_field_set('AUTHSVC_USER_EXTRA_UPDATABLE_FIELDS')
    return fields - NEVER_USER_UPDATABLE_FIELDS


def _signup_fields():
    """Fields a client may send to /register (besides email/password)."""
    return (_user_updatable_fields() | _config_field_set('AUTHSVC_SIGNUP_EXTRA_FIELDS')) \
        - NEVER_USER_UPDATABLE_FIELDS


#: Keys that are request plumbing, not user columns; never warned about.
_NON_FIELD_KEYS = frozenset({'password', 'current_password', 'confirm_password',
                             'password_confirmation', 'email', 'redirect_url'})


def _warn_ignored_fields(route, keys):
    ignored = sorted(k for k in keys if k not in _NON_FIELD_KEYS)
    if ignored:
        logger.warning(
            "%s ignored fields not in the client-writable allowlist: %s. If these are your "
            "own User columns, add them to AUTHSVC_USER_EXTRA_UPDATABLE_FIELDS (or "
            "AUTHSVC_SIGNUP_EXTRA_FIELDS for signup only), or set them in a hook.",
            route, ignored)


class _TrackingDict(dict):
    """A dict that remembers which keys were assigned (for before_signup)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.assigned = set()

    def __setitem__(self, key, value):
        self.assigned.add(key)
        super().__setitem__(key, value)

    def update(self, *args, **kwargs):
        other = dict(*args, **kwargs)
        self.assigned.update(other.keys())
        super().update(other)

    def setdefault(self, key, default=None):
        if key not in self:
            self.assigned.add(key)
        return super().setdefault(key, default)


def _default_signup_role_id():
    """Local signups: AUTHSVC_DEFAULT_ROLE_ID when the app set it, else None
    (the pre-0.3.0 behavior)."""
    if 'AUTHSVC_DEFAULT_ROLE_ID' in current_app.config:
        return current_app.config.get('AUTHSVC_DEFAULT_ROLE_ID')
    return None


def _get_audit_manager():
    """Safely get the AuditManager (returns None if audit is disabled)."""
    try:
        authsvc = current_app.extensions.get('authsvc')
        if authsvc and hasattr(authsvc, 'audit_manager'):
            return authsvc.audit_manager
    except Exception:
        pass
    return None

class UserManager:
    def __init__(self, user_data_access: UserDataAccess, cache=None):
        self.user_data_access = user_data_access
        self.cache = cache  # Cache is optional

    # --- Internal: fire-and-forget audit logging ---
    @staticmethod
    def _log_auth_event(action, user_id=None, success=True,
                        error_message=None, metadata=None):
        """Write to audit log. Never raises, never breaks the caller."""
        try:
            authsvc = current_app.extensions.get('authsvc')
            if authsvc and hasattr(authsvc, 'audit_manager'):
                authsvc.audit_manager.log_event(
                    action=action,
                    user_id=user_id,
                    success=success,
                    error_message=error_message,
                    metadata=metadata,
                )
        except Exception:
            pass

    @staticmethod
    def _get_hooks():
        """Safely get the HooksManager."""
        try:
            authsvc = current_app.extensions.get('authsvc')
            if authsvc and hasattr(authsvc, 'hooks'):
                return authsvc.hooks
        except Exception:
            pass
        return None

    @staticmethod
    def _revoke_other_sessions(user_id):
        audit_mgr = _get_audit_manager()
        if not audit_mgr:
            return
        current_session_id = None
        try:
            from flask_jwt_extended import get_jwt
            current_session_id = get_jwt().get('session_id')
        except Exception:
            pass
        audit_mgr.revoke_all_user_sessions(
            user_id, except_session_id=current_session_id, reason='password_change')

    def register_user(self, user_data):
        # Handle legacy format where frontend might send array  
        if isinstance(user_data, list) and user_data:
            user_data = user_data[0]
        if not isinstance(user_data, dict):
            return jsonify({'error': 'Email and password are required'}), 400
        if not user_data.get('email') or not user_data.get('password'):
            return jsonify({'error': 'Email and password are required'}), 400
        if not isinstance(user_data.get('password'), str):
            return jsonify({'error': 'Email and password are required'}), 400

        user_data = dict(user_data)
        if isinstance(user_data.get('email'), str):
            user_data['email'] = normalize_email(user_data['email'])
        if not is_valid_email_format(user_data['email']):
            return jsonify({'error': 'Invalid email format'}), 400

        # --- before_signup hook (Supabase parity) ---
        # Allows apps to validate/reject signups (e.g., domain restriction).
        # The hook sees the full request body and may add/override fields,
        # either by assigning keys on the dict it receives or by returning a
        # dict of overrides.
        client_keys = set(user_data)
        client_body = dict(user_data)
        user_data = _TrackingDict(user_data)
        hooks = self._get_hooks()
        overrides = None
        allowed_signup_keys = {'email', 'password'} | _signup_fields()
        if hooks and hooks.has_hooks('before_signup'):
            try:
                returned = hooks.fire('before_signup', user_data)
            except ValueError as exc:
                return jsonify({'error': str(exc)}), 400
            if isinstance(returned, dict) and returned is not user_data:
                # A hook that returns a modified COPY of the body
                # (``return {**data, 'x': 1}``) hands back every client key
                # too. Treat a client key whose value came back unchanged as
                # pass-through, not a server decision, or the copy would
                # re-admit client-chosen role_id / plan / tenant columns.
                overrides = {
                    k: v for k, v in returned.items()
                    if k not in client_keys or k in allowed_signup_keys
                    or k in user_data.assigned or v != client_body.get(k)
                }

        # Clients must not choose their own privileges or verification state
        # at signup. create_user() maps arbitrary keys onto model columns, so
        # before 0.3.0 a POST /register body could set role_id (e.g. the admin
        # role), provider, or any app-specific column (quota, plan, tenant).
        # Keep client-sent keys only if they're allowlisted signup fields;
        # keep anything a before_signup hook assigned or returned (a
        # server-side decision). 0.3.0 tracks hook writes explicitly; the old
        # identity check (`is not`) dropped a hook's value whenever it equalled
        # the client's (small ints and interned strings are the same object).
        server_keys = set(user_data.assigned) | set(overrides or ())
        kept = {
            k: v for k, v in user_data.items()
            if k in allowed_signup_keys or k in server_keys or k not in client_keys
        }
        if overrides:
            kept.update(overrides)
        _warn_ignored_fields('/register', set(user_data) - set(kept))
        user_data = kept
        if isinstance(user_data.get('email'), str):
            user_data['email'] = normalize_email(user_data['email'])
        if not is_valid_email_format(user_data.get('email')):
            return jsonify({'error': 'Invalid email format'}), 400
        if not isinstance(user_data.get('password'), str) or not user_data.get('password'):
            return jsonify({'error': 'Email and password are required'}), 400

        existing_user = self.user_data_access.find_user_by_email(user_data['email'])
        if existing_user:
            return jsonify({'error': 'Email is already registered'}), 400

        user_data['password_hash'] = self.user_data_access.set_password(user_data.pop('password'))
        # Local signups default to role_id=None (OAuth signups to 2) unless
        # the app sets AUTHSVC_DEFAULT_ROLE_ID; a before_signup hook may still
        # choose one.
        user_data.setdefault('role_id', _default_signup_role_id())
        user_data['is_verified'] = False  # Add verification flag

        logger.debug(f"Creating user with email: {user_data.get('email')}")
        try:
            new_user = self.user_data_access.create_user(user_data)
        except IntegrityError:
            # Same check-then-create race as OAuth's google_callback/
            # microsoft_callback (see that fix's commit for the production
            # incident this pattern caused) - a concurrent request for the
            # same email (a double-clicked signup, a retried submit) can
            # slip past the find_user_by_email check above and lose the
            # race on the DB's own unique constraint. Roll back so this
            # session isn't left poisoned for whatever request reuses it
            # next, and return the same "already registered" response the
            # pre-check would have given if it had seen the row in time -
            # unlike OAuth login, a duplicate explicit registration should
            # not silently succeed as the existing account.
            self.user_data_access.db.session.rollback()
            logger.info(
                f"Concurrent registration race for {user_data['email']} - "
                f"another request already created it"
            )
            return jsonify({'error': 'Email is already registered'}), 400
        logger.info(f"Created user with ID: {new_user.get('id')}")
        
        # Fire send_verification_email hook (app handles actual delivery).
        # The hook receives (user_dict, token).  The consuming app is
        # responsible for building the full verification URL. The library
        # never constructs frontend URLs (avoids Origin-header spoofing).
        hooks = self._get_hooks()
        if hooks and hooks.has_hooks('send_verification_email'):
            try:
                from flask_headless_auth.managers.verification_token import generate_confirmation_token
                token = generate_confirmation_token(new_user['email'])
                hooks.fire('send_verification_email', new_user, token)
                logger.info(f"send_verification_email hook fired for {new_user['email']}")
            except Exception as e:
                logger.warning(f"send_verification_email hook failed (non-fatal): {e}")
        else:
            logger.info("No send_verification_email hook registered, skipping email")

        # Fire send_welcome_email hook (optional, app handles delivery)
        if hooks and hooks.has_hooks('send_welcome_email'):
            try:
                hooks.fire('send_welcome_email', new_user)
            except Exception as e:
                logger.warning(f"send_welcome_email hook failed (non-fatal): {e}")

        self.user_data_access.log_user_activity(new_user['id'], "User registered")

        # --- Automatic audit: log signup ---
        self._log_auth_event(
            action='user.signup',
            user_id=new_user['id'],
            metadata={'provider': 'local'},
        )

        # --- after_signup hook (Supabase parity) ---
        if hooks and hooks.has_hooks('after_signup'):
            hooks.fire('after_signup', new_user)

        # --- on_user_created: every new account, local or OAuth ---
        if hooks and hooks.has_hooks('on_user_created'):
            hooks.fire('on_user_created', new_user, 'password')

        # Return both success message and user data for auto-login
        result = {
            'message': 'User registered successfully.',
            'user': new_user,  # Include user data for token generation
            'status': 201
        }
        logger.debug("Returning registration result")
        return result

    def confirm_email(self, token):
        from flask_headless_auth.managers.verification_token import confirm_token
        email = confirm_token(token)
        if not email:
            return jsonify({
                'success': False,
                'message': 'Verification link is invalid or has expired.',
                'error_code': 'INVALID_TOKEN'
            }), 400

        user = self.user_data_access.find_user_by_email(email)
        if not user:
            return jsonify({
                'success': False,
                'message': 'User not found.',
                'error_code': 'USER_NOT_FOUND'
            }), 404

        if user['is_verified']:
            return jsonify({
                'success': True,
                'message': 'Account already verified.',
                'user': {
                    'id': user['id'],
                    'email': user['email'],
                    'is_verified': True
                }
            }), 200

        # Mark the user as verified
        self.user_data_access.update_user(user['id'], {'is_verified': True})
        self.user_data_access.log_user_activity(user['id'], "User email verified")

        # --- Automatic audit: log email verification ---
        self._log_auth_event(
            action='user.email_verification',
            user_id=user['id'],
        )

        return jsonify({
            'success': True,
            'message': 'Email verified successfully.',
            'user': {
                'id': user['id'],
                'email': user['email'],
                'is_verified': True
            },
        }), 200

    def update_user(self, user_id, user_data):
        existing_user = self.user_data_access.find_user_by_email(user_id)
        if not existing_user:
            return jsonify({'error': 'User not found'}), 404

        if not isinstance(user_data, dict):
            return jsonify({'error': 'Request body must be a JSON object'}), 400
        user_data = dict(user_data)

        # Validation rules
        validation_errors = []

        # Email changes go through POST /change-email (password re-check +
        # re-verification). Changing it here used to keep is_verified=True for
        # an address the user never proved they own. Sending the unchanged
        # email back (whole-profile forms) is still fine.
        if 'email' in user_data:
            new_email = user_data.pop('email')
            if isinstance(new_email, str) and new_email.strip().lower() != str(existing_user['email']).lower():
                if not is_valid_email_format(new_email.strip()):
                    return jsonify({'error': 'Invalid email format'}), 400
                return jsonify({
                    'error': 'Email cannot be changed here. Use the change-email endpoint.',
                    'error_code': 'USE_CHANGE_EMAIL',
                }), 400

        # Phone validation
        if 'phone_number' in user_data and user_data['phone_number']:
            import re
            if not isinstance(user_data['phone_number'], str):
                user_data['phone_number'] = str(user_data['phone_number'])
            phone_pattern = r'^\+?[\d\s\-\(\)]{10,15}$'
            if not re.match(phone_pattern, user_data['phone_number']):
                validation_errors.append('Invalid phone number format')

        # Text field length validation
        text_limits = {
            'first_name': 50,
            'last_name': 50,
            'bio': 500,
            'occupation': 100,
            'address': 255,
            'city': 100,
            'state': 100,
            'country': 100,
            'zip_code': 10
        }

        for field, limit in text_limits.items():
            if field in user_data and user_data[field] and len(str(user_data[field])) > limit:
                validation_errors.append(f'{field.replace("_", " ").title()} must be {limit} characters or less')

        # Required fields validation
        required_fields = ['first_name', 'last_name']
        for field in required_fields:
            if field in user_data and (not user_data[field] or not str(user_data[field]).strip()):
                validation_errors.append(f'{field.replace("_", " ").title()} is required')

        # Date validation
        if 'date_of_birth' in user_data and user_data['date_of_birth']:
            try:
                birth_date = datetime.fromisoformat(
                    str(user_data['date_of_birth']).replace('Z', '+00:00')).replace(tzinfo=None)
                if birth_date > datetime.now():
                    validation_errors.append('Date of birth cannot be in the future')
                # Check if user is not too old (reasonable limit)
                elif (datetime.now() - birth_date).days > 365 * 150:
                    validation_errors.append('Invalid date of birth')
                else:
                    # Date columns need a date object (a raw string fails on
                    # SQLite and some MySQL drivers mid-flush).
                    user_data['date_of_birth'] = birth_date.date()
            except (ValueError, TypeError):
                validation_errors.append('Invalid date format for date of birth')

        if validation_errors:
            return jsonify({'error': '; '.join(validation_errors)}), 400

        updatable_fields = _user_updatable_fields()

        # Handle password update separately (extract before protected-field filter)
        new_password_hash = None
        if 'password' in user_data:
            new_password = user_data['password']
            del user_data['password']
            current_password = user_data.pop('current_password', None)

            # New password strength check
            if not isinstance(new_password, str) or len(new_password) < 6:
                return jsonify({'error': 'Password must be at least 6 characters'}), 400

            # Verify current password for local-auth users. Without this
            # check, any active session could silently take over the
            # account by resetting the password. Pure-OAuth users (no
            # password_hash) may set a password without verification.
            auth_user = self.user_data_access.find_user_by_email(user_id, include_password_hash=True)
            existing_hash = auth_user.get('password_hash') if auth_user else None
            if existing_hash:
                if not current_password:
                    return jsonify({'error': 'Current password is required'}), 400
                if not self.user_data_access.verify_password(existing_hash, current_password):
                    self._log_auth_event(
                        action='user.password_change',
                        user_id=existing_user['id'],
                        success=False,
                        error_message='Invalid current password',
                    )
                    return jsonify({'error': 'Current password is incorrect'}), 400

            hooks = self._get_hooks()
            if hooks and hooks.has_hooks('before_password_change'):
                try:
                    hooks.fire('before_password_change', existing_user['id'], {'method': 'update_user'})
                except ValueError as exc:
                    return jsonify({'error': str(exc)}), 400

            new_password_hash = self.user_data_access.set_password(new_password)

        # Sanitize and prepare update data
        update_data = {}
        for k, v in user_data.items():
            if k in updatable_fields:
                # Sanitize string fields
                if isinstance(v, str):
                    update_data[k] = v.strip() if v else None
                else:
                    update_data[k] = v
        _warn_ignored_fields('/update_user', set(user_data) - set(update_data))

        # Inject password_hash after filter (it's protected from user input but allowed here)
        if new_password_hash:
            update_data['password_hash'] = new_password_hash

        try:
            self.user_data_access.update_user(existing_user['id'], update_data)
        except IntegrityError:
            # A unique-constraint violation on an app-specific updatable
            # column (e.g. a unique phone number). Roll back so the session
            # isn't left poisoned.
            self.user_data_access.db.session.rollback()
            return jsonify({'error': 'That value is already in use'}), 400
        except Exception as exc:
            self.user_data_access.db.session.rollback()
            logger.warning(f"update_user failed for user {existing_user['id']}: {exc}")
            return jsonify({'error': 'Could not update user'}), 400

        if new_password_hash:
            # A password change logs out every OTHER session (the current one
            # keeps working), so a stolen session can't outlive the change.
            self._revoke_other_sessions(existing_user['id'])
            hooks = self._get_hooks()
            if hooks and hooks.has_hooks('after_password_change'):
                hooks.fire('after_password_change', existing_user['id'])
        self.user_data_access.log_user_activity(existing_user['id'], "User details updated")

        # --- Automatic audit: log profile update ---
        action = 'user.password_change' if 'password_hash' in update_data else 'user.profile_update'
        self._log_auth_event(
            action=action,
            user_id=existing_user['id'],
            metadata={'fields': list(update_data.keys())},
        )

        updated_user = self.user_data_access.find_user_by_email(user_id)
        return jsonify({'message': 'User updated successfully', 'user': updated_user}), 200

    def login_user(self, user_data):
        if not isinstance(user_data, dict):
            user_data = {}
        # Non-string credentials can't match anything; normalise them so the
        # lookups/logging below never crash into a 500.
        if not isinstance(user_data.get('email'), str):
            user_data = {**user_data, 'email': ''}
        if not isinstance(user_data.get('password'), str):
            user_data = {**user_data, 'password': ''}

        # --- before_login hook (Supabase parity) ---
        hooks = self._get_hooks()
        if hooks and hooks.has_hooks('before_login'):
            try:
                hooks.fire('before_login', user_data)
            except ValueError as exc:
                return {'error': str(exc), 'status': 400}

        user_data = {**user_data, 'email': normalize_email(user_data.get('email'))}

        # --- Brute-force protection (Supabase parity) ---
        # Counted per client IP (AUTHSVC_MAX_LOGIN_ATTEMPTS) AND, since 0.3.0,
        # per account (AUTHSVC_MAX_LOGIN_ATTEMPTS_PER_ACCOUNT), so rotating
        # IPs can't guess one account's password indefinitely. Behind a proxy
        # remote_addr is the proxy unless the app applies ProxyFix.
        audit_mgr = _get_audit_manager()
        max_attempts = current_app.config.get('AUTHSVC_MAX_LOGIN_ATTEMPTS', 5)
        max_account_attempts = current_app.config.get('AUTHSVC_MAX_LOGIN_ATTEMPTS_PER_ACCOUNT', 10)
        attempt_window = current_app.config.get('AUTHSVC_LOGIN_ATTEMPT_WINDOW', 30)

        # Include password_hash for authentication
        user = (self.user_data_access.find_user_by_email(user_data.get('email'), include_password_hash=True)
                if user_data.get('email') else None)

        if audit_mgr and (max_attempts or max_account_attempts):
            ip_address = None
            try:
                ip_address = request.remote_addr
            except Exception:
                pass

            limited = False
            if max_attempts:
                limited = audit_mgr.get_failed_login_count(
                    ip_address=ip_address, window_minutes=attempt_window) >= max_attempts
            if not limited and max_account_attempts and user:
                limited = audit_mgr.get_failed_login_count(
                    user_id=user['id'], window_minutes=attempt_window) >= max_account_attempts
            if limited:
                self._log_auth_event(
                    action='user.login_failed',
                    success=False,
                    error_message='Too many failed attempts (rate limited)',
                    metadata={'email': user_data.get('email', '')[:50], 'ip': ip_address},
                )
                remaining_minutes = attempt_window
                return {
                    'error': f'Too many login attempts. Try again in {remaining_minutes} minutes.',
                    'error_code': 'TOO_MANY_ATTEMPTS',
                    'status': 429,
                    'retry_after_minutes': remaining_minutes,
                }

        if user:
            password_ok = self.user_data_access.verify_password(
                user.get('password_hash'), user_data.get('password'))
            if not user.get('password_hash'):
                # OAuth-only account: same work as a real check (timing).
                self._dummy_password_check(user_data.get('password'))
        else:
            password_ok = self._dummy_password_check(user_data.get('password'))

        if not user or not password_ok:
            # --- Automatic audit: log failed login attempt ---
            self._log_auth_event(
                action='user.login_failed',
                user_id=user['id'] if user else None,
                success=False,
                error_message='Invalid email or password',
                metadata={'email': user_data.get('email', '')[:50]},
            )
            return {'error': 'Invalid email or password', 'status': 401}

        # --- Block banned/deactivated users (Supabase parity) ---
        if not user.get('is_active', True):
            self._log_auth_event(
                action='user.login_failed',
                user_id=user['id'],
                success=False,
                error_message='Account is deactivated',
            )
            return {
                'error': 'Your account has been deactivated. Contact your administrator.',
                'status': 403,
                'error_code': 'ACCOUNT_DEACTIVATED',
            }

        require_verification = current_app.config.get('REQUIRE_EMAIL_VERIFICATION', False)

        if require_verification and not user['is_verified']:
            return {
                'error': 'Email not verified. Please check your email.',
                'status': 403,
                'is_verified': False,
                'user_id': user['id']
            }

        self.user_data_access.update_user(user['id'], {'last_login_at': datetime.utcnow()})
        self.user_data_access.log_user_activity(user['id'], "User logged in")

        # Remove password_hash from response for security
        safe_user = {k: v for k, v in user.items() if k != 'password_hash'}

        # --- after_login hook (Supabase parity) ---
        if hooks and hooks.has_hooks('after_login'):
            hooks.fire('after_login', safe_user)

        return {
            'user': safe_user,
            'is_verified': user['is_verified'],
            'require_verification': require_verification
        }

    def _dummy_password_check(self, password):
        dummy = getattr(self.user_data_access, 'dummy_password_check', None)
        if dummy is not None:
            try:
                dummy(password)
            except Exception:
                pass
        return False

    def request_password_reset(self, email, redirect_url=None):
        # CWE-601: redirect_url is client supplied. Validate it against the
        # redirect allowlist BEFORE the hook sees it; a rejected value becomes
        # None so the hook falls back to its own default URL. Without this an
        # attacker could request a reset for a victim's email with
        # redirect_url=https://evil.example and the victim's real reset token
        # would be mailed inside a link to the attacker's host.
        if redirect_url is not None:
            redirect_url = validate_redirect_url(redirect_url)

        if not isinstance(email, str) or not email:
            return jsonify({'message': 'If an account exists, a reset link has been sent.'}), 200
        user = self.user_data_access.find_user_by_email(normalize_email(email))
        if not user:
            # Return same message to prevent email enumeration
            return jsonify({'message': 'If an account exists, a reset link has been sent.'}), 200

        # Per-recipient cooldown (0.3.0): the route rate limit is per client
        # IP, so without this anyone could mail-bomb one address from many
        # IPs. Same answer either way (no enumeration).
        try:
            cooldown = int(current_app.config.get('AUTHSVC_PASSWORD_RESET_COOLDOWN_SECONDS', 60) or 0)
        except (TypeError, ValueError):
            cooldown = 60
        latest = getattr(self.user_data_access, 'latest_password_reset_requested_at', None)
        if cooldown > 0 and latest is not None:
            try:
                last = latest(user['id'])
            except Exception:
                last = None
            if last is not None and datetime.utcnow() - last < timedelta(seconds=cooldown):
                logger.info(f"Password reset for user {user['id']} skipped (cooldown {cooldown}s)")
                return jsonify({'message': 'If an account exists, a reset link has been sent.'}), 200

        token = uuid.uuid4().hex
        expires_at = datetime.utcnow() + timedelta(hours=1)
        self.user_data_access.create_password_reset_token(user['id'], token, expires_at)

        # Fire send_password_reset_email hook.
        # Signature: (user_dict, token, redirect_url)
        #   redirect_url is either None or a URL whose origin passed
        #   validate_redirect_url() above.
        hooks = self._get_hooks()
        if hooks and hooks.has_hooks('send_password_reset_email'):
            try:
                hooks.fire('send_password_reset_email', user, token, redirect_url)
                logger.info(f"send_password_reset_email hook fired for user {user['id']}")
            except Exception as e:
                logger.warning(f"send_password_reset_email hook failed (non-fatal): {e}")
        else:
            logger.warning(
                "No send_password_reset_email hook registered; "
                "token created but no email will be sent"
            )

        self.user_data_access.log_user_activity(user['id'], "Password reset requested")

        # --- Automatic audit: log password reset request ---
        self._log_auth_event(
            action='user.password_reset_request',
            user_id=user['id'],
        )

        return jsonify({'message': 'If an account exists, a reset link has been sent.'}), 200

    def reset_password(self, token, new_password):
        """
        Complete the password reset: validate token, update password, invalidate token.
        """
        if not isinstance(new_password, str) or len(new_password) < 6:
            return jsonify({'error': 'Password must be at least 6 characters'}), 400

        invalid = (jsonify({
            'error': 'Reset link is invalid or has expired.',
            'error_code': 'INVALID_TOKEN'
        }), 400)

        # Validate without burning first so a before_password_change rejection
        # (for instance password reuse / strength rules) does not leave the
        # user with a dead reset link.
        user_id = self.user_data_access.verify_password_reset_token(token)
        if not user_id:
            return invalid

        hooks = self._get_hooks()
        if hooks and hooks.has_hooks('before_password_change'):
            try:
                hooks.fire('before_password_change', user_id, {'method': 'reset_token'})
            except ValueError as exc:
                return jsonify({'error': str(exc)}), 400

        consume = getattr(self.user_data_access, 'consume_password_reset_token', None)
        if consume is not None:
            # Atomic validate-and-burn: two concurrent submissions of the same
            # link can't both reset the password.
            consumed_id = consume(token)
            if not consumed_id:
                return invalid
            user_id = consumed_id
        else:
            # Custom UserDataAccess implementations without the atomic method.
            self.user_data_access.invalidate_password_reset_token(token)

        new_hash = self.user_data_access.set_password(new_password)
        self.user_data_access.update_user(user_id, {'password_hash': new_hash})

        # Whoever had a session before the reset (possibly the reason for the
        # reset) loses it.
        audit_mgr = _get_audit_manager()
        if audit_mgr:
            audit_mgr.revoke_all_user_sessions(user_id, reason='password_reset')

        # Clear brute-force lockout so the user can log in immediately
        audit_mgr = _get_audit_manager()
        if audit_mgr:
            audit_mgr.clear_failed_login_attempts(user_id)

        self.user_data_access.log_user_activity(user_id, "Password reset completed")

        self._log_auth_event(
            action='user.password_change',
            user_id=user_id,
            metadata={'method': 'reset_token'},
        )

        if hooks and hooks.has_hooks('after_password_change'):
            hooks.fire('after_password_change', user_id)

        return jsonify({'message': 'Password has been reset successfully.'}), 200

    def change_email(self, current_email, new_email, password=None):
        """
        Change the authenticated user's email address.

        Requires the current password for local-auth users. The new email
        must be valid and unused. On success the account is marked
        unverified and a fresh verification email is dispatched via the
        send_verification_email hook (if registered).

        Since 0.3.0 every session of the user is revoked (the route then
        issues fresh tokens on a new session and blacklists the tokens of the
        request), so no token minted for the old address stays usable.

        Known limitation (deferred): the new address becomes the login email
        immediately, before it is verified; storing it as "pending" until
        confirmation needs a schema change. The OAuth takeover rule (an OAuth
        login for an unverified account removes its password and sessions)
        stops the pre-claimed-address attack that this would otherwise allow.
        """
        if not new_email or not str(new_email).strip():
            return jsonify({'error': 'New email is required'}), 400

        new_email = str(new_email).strip().lower()
        if not is_valid_email_format(new_email):
            return jsonify({'error': 'Invalid email format'}), 400

        auth_user = self.user_data_access.find_user_by_email(
            current_email, include_password_hash=True)
        if not auth_user:
            return jsonify({'error': 'User not found'}), 404

        if new_email == normalize_email(current_email):
            return jsonify({'error': 'New email must be different from your current email'}), 400

        if self.user_data_access.find_user_by_email(new_email):
            return jsonify({'error': 'Email is already in use'}), 400

        # Verify current password for local-auth users
        existing_hash = auth_user.get('password_hash')
        if existing_hash:
            if not password:
                return jsonify({'error': 'Password is required to change your email'}), 400
            if not self.user_data_access.verify_password(existing_hash, password):
                self._log_auth_event(
                    action='user.email_change',
                    user_id=auth_user['id'],
                    success=False,
                    error_message='Invalid password',
                )
                return jsonify({'error': 'Password is incorrect'}), 400

        user_id = auth_user['id']

        # --- before_email_change hook (blocking) ---
        hooks = self._get_hooks()
        if hooks and hooks.has_hooks('before_email_change'):
            try:
                hooks.fire('before_email_change', auth_user, new_email)
            except ValueError as exc:
                return jsonify({'error': str(exc)}), 400

        # Update email and force re-verification
        try:
            self.user_data_access.update_user(user_id, {
                'email': new_email,
                'is_verified': False,
            })
        except IntegrityError:
            # Lost the check-then-write race on the email unique index.
            self.user_data_access.db.session.rollback()
            return jsonify({'error': 'Email is already in use'}), 400
        self.user_data_access.log_user_activity(user_id, "Email address changed")

        audit_mgr = _get_audit_manager()
        if audit_mgr:
            audit_mgr.revoke_all_user_sessions(user_id, reason='email_change')

        self._log_auth_event(
            action='user.email_change',
            user_id=user_id,
            metadata={'old_email': current_email, 'new_email': new_email},
        )

        updated_user = self.user_data_access.find_user_by_email(new_email)

        # Dispatch verification email to the new address (app delivers)
        if hooks and hooks.has_hooks('send_verification_email'):
            try:
                from flask_headless_auth.managers.verification_token import generate_confirmation_token
                token = generate_confirmation_token(new_email)
                hooks.fire('send_verification_email', updated_user, token)
            except Exception as e:
                logger.warning(f"send_verification_email hook failed (non-fatal): {e}")

        # --- after_email_change hook (non-blocking) ---
        if hooks and hooks.has_hooks('after_email_change'):
            try:
                hooks.fire('after_email_change', updated_user)
            except Exception as e:
                logger.warning(f"after_email_change hook failed (non-fatal): {e}")

        return jsonify({
            'message': 'Email changed successfully. Please verify your new email address.',
            'user': updated_user,
        }), 200

    def delete_account(self, current_email, password=None):
        """
        Permanently delete the authenticated user's account.

        Requires a matching password for local-auth users. Pure-OAuth
        users (no password_hash) can delete without a password.
        """
        auth_user = self.user_data_access.find_user_by_email(
            current_email, include_password_hash=True)
        if not auth_user:
            return jsonify({'error': 'User not found'}), 404

        # Verify password for local-auth users
        existing_hash = auth_user.get('password_hash')
        if existing_hash:
            if not password:
                return jsonify({'error': 'Password is required to delete your account'}), 400
            if not self.user_data_access.verify_password(existing_hash, password):
                self._log_auth_event(
                    action='user.account_delete',
                    user_id=auth_user['id'],
                    success=False,
                    error_message='Invalid password',
                )
                return jsonify({'error': 'Password is incorrect'}), 400

        user_id = auth_user['id']

        # --- before_account_delete hook (blocking) ---
        hooks = self._get_hooks()
        if hooks and hooks.has_hooks('before_account_delete'):
            try:
                hooks.fire('before_account_delete', auth_user)
            except ValueError as exc:
                return jsonify({'error': str(exc)}), 400

        # Audit BEFORE deletion so the user_id FK is still valid
        self._log_auth_event(
            action='user.account_delete',
            user_id=user_id,
        )

        self.user_data_access.delete_user(user_id)

        # --- after_account_delete hook (non-blocking) ---
        if hooks and hooks.has_hooks('after_account_delete'):
            try:
                hooks.fire('after_account_delete', {'id': user_id, 'email': current_email})
            except Exception as e:
                logger.warning(f"after_account_delete hook failed (non-fatal): {e}")

        return jsonify({'message': 'Account deleted successfully'}), 200
