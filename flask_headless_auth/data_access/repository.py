"""
flask_headless_auth.data_access.repository
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

SQLAlchemy implementation of data access layer.
"""

from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy.inspection import inspect
from datetime import datetime
from typing import Optional, Dict, Any

from flask_headless_auth.interfaces import UserDataAccess
from flask_headless_auth import extensions

# No longer need lazy imports - models are passed as constructor arguments


class SQLAlchemyUserRepository(UserDataAccess):
    """SQLAlchemy implementation of user data access."""
    
    def __init__(self, user_model, blacklisted_token_model=None, 
                 mfa_token_model=None, password_reset_token_model=None,
                 user_activity_log_model=None):
        """
        Initialize repository with model classes.
        
        Args:
            user_model: User model class
            blacklisted_token_model: BlacklistedToken model class
            mfa_token_model: MFAToken model class
            password_reset_token_model: PasswordResetToken model class
            user_activity_log_model: UserActivityLog model class
        """
        self.User = user_model
        self.BlacklistedToken = blacklisted_token_model
        self.MFAToken = mfa_token_model
        self.PasswordResetToken = password_reset_token_model
        self.UserActivityLog = user_activity_log_model
    
    @property
    def db(self):
        """Get database instance."""
        return extensions.db or extensions.get_db()

    def _commit(self):
        """Commit, rolling back on failure so the session is never left poisoned.

        Without the rollback a failed flush/commit leaves the scoped session in
        "needs rollback" state and every later DB call in the same request
        (audit log, activity log, a retry) fails with PendingRollbackError,
        hiding the real error.
        """
        try:
            self.db.session.commit()
        except Exception:
            self.db.session.rollback()
            raise
    
    def _to_dict(self, obj, include_password_hash=False):
        """
        Convert SQLAlchemy model to dictionary.
        
        Args:
            obj: SQLAlchemy model instance
            include_password_hash: If True, includes password_hash for internal auth use
        """
        if obj is None:
            return None
        
        # For internal authentication, use raw column attrs to include password_hash
        if include_password_hash:
            result = {c.key: getattr(obj, c.key) for c in inspect(obj).mapper.column_attrs}
            return result
        
        # For external use, use to_dict() which excludes sensitive fields
        if hasattr(obj, 'to_dict'):
            return obj.to_dict()
        return {c.key: getattr(obj, c.key) for c in inspect(obj).mapper.column_attrs}
    
    def find_user_by_email(self, email: str, include_password_hash=False) -> Optional[Dict[str, Any]]:
        """
        Find user by email.
        
        Args:
            email: User's email address
            include_password_hash: If True, includes password_hash for authentication
        """
        user = self._find_user_model_by_email(email)
        return self._to_dict(user, include_password_hash=include_password_hash) if user else None

    @staticmethod
    def _lower_fallback_enabled() -> bool:
        try:
            from flask import current_app, has_app_context
            return bool(has_app_context() and current_app.config.get('AUTHSVC_EMAIL_LOWER_FALLBACK'))
        except Exception:
            return False

    def _session_dialect_name(self) -> str:
        try:
            bind = self.User.query.session.get_bind()
            return (getattr(getattr(bind, 'dialect', None), 'name', '') or '').lower()
        except Exception:
            return ''

    def _find_user_model_by_email(self, email):
        """Case-insensitive email lookup that still uses the email index.

        New rows are stored normalized (stripped, lowercased), so the exact
        match on the normalized value hits the unique index for them. Rows
        written with mixed case by 0.2.x only match the ``lower()`` fallback,
        which can't use a plain index; it only runs on a miss. On MySQL/MariaDB
        with a case-insensitive collation (the default) the first query already
        matches those rows, so skip the full-table ``lower()`` scan on misses
        unless ``AUTHSVC_EMAIL_LOWER_FALLBACK`` is explicitly enabled.
        """
        if not isinstance(email, str) or not email.strip():
            return None
        normalized = email.strip().lower()
        user = self.User.query.filter_by(email=normalized).first()
        if user is not None:
            return user
        if self._session_dialect_name() in ('mysql', 'mariadb') and not self._lower_fallback_enabled():
            return None
        from sqlalchemy import func
        return (self.User.query
                .filter(func.lower(self.User.email) == normalized)
                .order_by(self.User.id)
                .first())
    
    def create_user(self, user_data: Dict[str, Any], commit: bool = True) -> Dict[str, Any]:
        """
        Create new user.
        
        Args:
            user_data: User data dictionary
            commit: Whether to commit the transaction (default True).
                    Set to False to batch multiple operations.
        """
        # Map and filter data
        mapped_data = self.map_user_data(user_data)
        filtered_data = self.filter_valid_fields(mapped_data, self.User)
        
        # Set defaults
        if 'role_id' not in filtered_data:
            filtered_data['role_id'] = 2  # Default role
        
        # Create user
        user = self.User(**filtered_data)
        self.db.session.add(user)
        
        if commit:
            self._commit()
        
        return self._to_dict(user)
    
    def update_user(self, user_id: int, user_data: Dict[str, Any], commit: bool = True) -> None:
        """
        Update existing user.
        
        Args:
            user_id: User ID to update
            user_data: User data dictionary
            commit: Whether to commit the transaction (default True).
                    Set to False to batch multiple operations.
        """
        user = self.User.query.get(user_id)
        if user:
            mapped_data = self.map_user_data(user_data)
            filtered_data = self.filter_valid_fields(mapped_data, self.User)
            
            for key, value in filtered_data.items():
                setattr(user, key, value)
            
            if commit:
                self._commit()
    
    def verify_password(self, stored_password: str, provided_password: str) -> bool:
        """Verify password against hash.

        Returns False (never raises) when either side is missing or not a
        string: OAuth-only accounts have ``password_hash = None`` and a
        malformed login body can send a non-string password. Werkzeug raises
        AttributeError/TypeError on those, which used to turn a wrong-password
        401 into a 500.
        """
        if not stored_password or not isinstance(stored_password, str):
            return False
        if not isinstance(provided_password, str) or not provided_password:
            return False
        try:
            return check_password_hash(stored_password, provided_password)
        except (ValueError, TypeError, AttributeError):
            # Unknown/corrupt hash format.
            return False
    
    def set_password(self, password: str) -> str:
        """Hash password."""
        return generate_password_hash(password)

    _dummy_hash = None

    def dummy_password_check(self, provided_password) -> bool:
        """Spend the same time as a real check, for accounts that don't exist.

        Without it a login for an unknown email returned measurably faster
        than one for a real account with a wrong password, which let an
        attacker enumerate registered emails by timing. Always returns False.
        """
        if SQLAlchemyUserRepository._dummy_hash is None:
            SQLAlchemyUserRepository._dummy_hash = generate_password_hash('authsvc-dummy-password')
        candidate = provided_password if isinstance(provided_password, str) and provided_password else 'x'
        try:
            check_password_hash(SQLAlchemyUserRepository._dummy_hash, candidate)
        except Exception:
            pass
        return False
    
    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        """Get user by ID."""
        user = self.User.query.get(user_id)
        return self._to_dict(user) if user else None
    
    def get_all_users(self):
        """Get all users."""
        users = self.User.query.all()
        return [self._to_dict(user) for user in users]
    
    def delete_user(self, user_id: int, commit: bool = True) -> None:
        """
        Delete user.
        
        Args:
            user_id: User ID to delete
            commit: Whether to commit the transaction (default True).
        """
        user = self.User.query.get(user_id)
        if user:
            self.db.session.delete(user)
            if commit:
                self._commit()
    
    def create_mfa_token(self, user_id: int, token: str, expires_at: datetime, commit: bool = True) -> None:
        """
        Create MFA token.
        
        Args:
            commit: Whether to commit the transaction (default True).
        """
        mfa_token = self.MFAToken(user_id=user_id, token=token, expires_at=expires_at)
        self.db.session.add(mfa_token)
        if commit:
            self._commit()
    
    def verify_mfa_token(self, user_id: int, token: str, commit: bool = True) -> bool:
        """
        Verify MFA token.
        
        Args:
            commit: Whether to commit the transaction (default True).
        """
        mfa_token = self.MFAToken.query.filter_by(
            user_id=user_id, token=token
        ).filter(
            self.MFAToken.expires_at > datetime.utcnow()
        ).first()
        
        if not mfa_token:
            return False
        # Conditional DELETE so two concurrent verifications of the same code
        # can't both succeed: only the request whose DELETE removes the row wins.
        deleted = self.MFAToken.query.filter_by(id=mfa_token.id).delete(
            synchronize_session=False)
        if commit:
            self._commit()
        return deleted == 1

    def invalidate_mfa_tokens(self, user_id: int, commit: bool = True) -> None:
        """Delete every outstanding MFA code for a user."""
        self.MFAToken.query.filter_by(user_id=user_id).delete(synchronize_session=False)
        if commit:
            self._commit()
    
    def create_password_reset_token(self, user_id: int, token: str, expires_at: datetime, commit: bool = True) -> None:
        """
        Create password reset token.
        
        Args:
            commit: Whether to commit the transaction (default True).
        """
        reset_token = self.PasswordResetToken(
            user_id=user_id, 
            token=token, 
            expires_at=expires_at
        )
        self.db.session.add(reset_token)
        if commit:
            self._commit()
    
    def latest_password_reset_requested_at(self, user_id: int) -> Optional[datetime]:
        """``created_at`` of the user's newest outstanding reset token, or None."""
        if self.PasswordResetToken is None or not hasattr(self.PasswordResetToken, 'created_at'):
            return None
        row = (self.PasswordResetToken.query
               .filter_by(user_id=user_id)
               .order_by(self.PasswordResetToken.created_at.desc())
               .first())
        return row.created_at if row else None

    def verify_password_reset_token(self, token: str) -> Optional[int]:
        """Verify password reset token and return user_id."""
        reset_token = self.PasswordResetToken.query.filter_by(
            token=token
        ).filter(
            self.PasswordResetToken.expires_at > datetime.utcnow()
        ).first()
        
        if reset_token:
            return reset_token.user_id
        return None

    def consume_password_reset_token(self, token: str) -> Optional[int]:
        """Atomically validate AND burn a reset token. Returns user_id or None.

        verify + invalidate as two steps let two concurrent submissions of the
        same link both pass verification. Here only the request whose DELETE
        actually removes the row gets the user id.
        """
        if not token or not isinstance(token, str):
            return None
        reset_token = self.PasswordResetToken.query.filter_by(
            token=token
        ).filter(
            self.PasswordResetToken.expires_at > datetime.utcnow()
        ).first()
        if not reset_token:
            return None
        user_id = reset_token.user_id
        deleted = self.PasswordResetToken.query.filter_by(id=reset_token.id).delete(
            synchronize_session=False)
        self._commit()
        return user_id if deleted == 1 else None

    def invalidate_password_reset_token(self, token: str, commit: bool = True) -> None:
        """Delete a password reset token so it cannot be reused."""
        self.PasswordResetToken.query.filter_by(token=token).delete()
        if commit:
            self._commit()

    def log_user_activity(self, user_id: int, activity: str, commit: bool = True) -> None:
        """
        Log user activity.
        
        Args:
            commit: Whether to commit the transaction (default True).
        """
        try:
            log = self.UserActivityLog(user_id=user_id, activity=activity)
            self.db.session.add(log)
            if commit:
                self._commit()
        except Exception as e:
            # Fail gracefully if activity logging table schema is outdated
            import logging
            logger = logging.getLogger(__name__)
            logger.warning(f"Activity logging failed (schema mismatch?): {e}")
            if commit:
                self.db.session.rollback()
    
    def blacklist_token(self, jti: str, commit: bool = True) -> None:
        """
        Blacklist JWT token.
        
        Args:
            commit: Whether to commit the transaction (default True).
        """
        blacklisted_token = self.BlacklistedToken(jti=jti)
        self.db.session.add(blacklisted_token)
        if commit:
            self._commit()
    
    def is_token_blacklisted(self, jti: str) -> bool:
        """Check if token is blacklisted."""
        try:
            return self.BlacklistedToken.query.filter_by(jti=jti).first() is not None
        except Exception as e:
            # See core.py's check_if_token_blacklisted for why this rollback
            # matters: without it, any transient DB error here (not just a
            # schema mismatch) leaves the session poisoned for the rest of
            # the request instead of just this one check.
            self.db.session.rollback()
            import logging
            logger = logging.getLogger(__name__)
            logger.warning(f"Token blacklist check failed (schema mismatch?): {e}")
            return False  # Assume not blacklisted if we can't check
    
    def purge_blacklist_entries(self, jti_prefix: str, older_than: datetime) -> int:
        """Delete blacklist rows whose jti starts with ``jti_prefix`` and that
        were created before ``older_than``. Returns the number deleted.

        Used to clean up burned one-time OAuth codes (``oauth_code:<jti>``),
        which are worthless once their short TTL has passed.
        """
        model = self.BlacklistedToken
        if model is None or not hasattr(model, 'created_at'):
            return 0
        try:
            deleted = model.query.filter(
                model.jti.like(f'{jti_prefix}%'),
                model.created_at < older_than,
            ).delete(synchronize_session=False)
            self._commit()
            return deleted or 0
        except Exception:
            try:
                self.db.session.rollback()
            except Exception:
                pass
            raise

    def filter_valid_fields(self, data: Dict[str, Any], model) -> Dict[str, Any]:
        """Filter data to include only valid model fields."""
        model_fields = {column.key for column in inspect(model).mapper.column_attrs}
        return {key: value for key, value in data.items() if key in model_fields}
    
    def map_user_data(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Map user data field names."""
        mapping = {
            'emailAddress': 'email',
            'userPassword': 'password_hash',
            'phone': 'phone_number',
        }
        return {mapping.get(key, key): value for key, value in data.items()}

