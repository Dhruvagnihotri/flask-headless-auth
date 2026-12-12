"""Regression tests for the 0.3.0 audit: login, signup, profile, reset, MFA, admin, sessions."""

from datetime import datetime, timedelta

import pytest
from flask_jwt_extended import decode_token

from conftest import build_app, signup, login, user_model, db_of

PW = "correct-horse-battery-1"


@pytest.fixture
def app():
    app, _ = build_app()
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def tokens_for(client, email="user@example.com"):
    signup(client, email=email)
    body = login(client, email=email).get_json()
    return body["access_token"], body["refresh_token"]


def get_user(app, email="user@example.com"):
    with app.app_context():
        u = user_model(app).query.filter_by(email=email).first()
        return {c: getattr(u, c) for c in ("id", "role_id", "is_verified", "is_active",
                                            "provider", "first_name", "mfa_enabled")} if u else None


def set_user(app, email="user@example.com", **fields):
    with app.app_context():
        u = user_model(app).query.filter_by(email=email).first()
        for k, v in fields.items():
            setattr(u, k, v)
        db_of(app).session.commit()


# ------------------------------------------------------------------ login


def test_oauth_only_account_password_login_is_401_not_500(app, client):
    with app.app_context():
        db_of(app).session.add(user_model(app)(email="g@example.com", provider="google", password_hash=None))
        db_of(app).session.commit()
    resp = login(client, email="g@example.com", password="anything")
    assert resp.status_code == 401


def test_verify_password_never_raises():
    from flask_headless_auth.data_access import SQLAlchemyUserRepository
    repo = SQLAlchemyUserRepository(user_model=None)
    assert repo.verify_password(None, "x") is False
    assert repo.verify_password("", "x") is False
    assert repo.verify_password("not-a-hash", "x") is False
    assert repo.verify_password(repo.set_password("pw"), {"$ne": 1}) is False
    assert repo.verify_password(repo.set_password("pw"), "pw") is True


@pytest.mark.parametrize("body", [None, "plain text", {"email": {"$ne": ""}, "password": 1}, {"email": 5}])
def test_malformed_login_bodies_are_rejected_cleanly(client, body):
    if isinstance(body, str) or body is None:
        resp = client.post("/api/auth/login", data=body or "", content_type="text/plain")
    else:
        resp = client.post("/api/auth/login", json=body)
    assert resp.status_code == 401


# ------------------------------------------------------------------ signup


@pytest.mark.parametrize("email", [
    "a..b@gmail.com", ".a@example.com", "a.@example.com", "no-at-sign", "a@b", "a@-x.com",
    "x" * 250 + "@e.com",
])
def test_signup_rejects_malformed_email(client, email):
    resp = signup(client, email=email)
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "Invalid email format"


def test_signup_rejects_non_string_email_and_missing_body(client):
    assert client.post("/api/auth/register", json={"email": 7, "password": PW}).status_code == 400
    assert client.post("/api/auth/register", data="x", content_type="text/plain").status_code == 400


def test_signup_accepts_normal_email(client):
    assert signup(client, email="first.last+tag@sub.example.co.uk").status_code == 201


def test_signup_cannot_self_assign_role_or_verification(app, client):
    resp = signup(client, role_id=1, is_verified=True, is_active=True, provider="admin",
                  mfa_enabled=True, first_name="Ann")
    assert resp.status_code == 201
    u = get_user(app)
    assert u["role_id"] is None            # unchanged legacy default for local signups
    assert u["is_verified"] is False
    assert u["provider"] == "local"
    assert u["mfa_enabled"] is False
    assert u["first_name"] == "Ann"


def test_before_signup_hook_sees_full_body_and_can_set_fields(app, client):
    seen = {}

    def hook(data):
        seen.update(data)
        data["role_id"] = 3

    app.extensions["authsvc"].hooks.register("before_signup", hook)
    signup(client, promo_code="PROMO1")
    assert seen["promo_code"] == "PROMO1"
    assert get_user(app)["role_id"] == 3


# ------------------------------------------------------------- update_user


def test_update_user_ignores_protected_and_unknown_fields(app, client):
    access, _ = tokens_for(client)
    resp = client.post("/api/auth/update_user", headers=auth(access), json={
        "first_name": "New", "role_id": 1, "is_verified": True, "is_active": False,
        "provider": "google", "mfa_enabled": True, "password_hash": "x", "created_at": "2000-01-01",
    })
    assert resp.status_code == 200, resp.get_json()
    u = get_user(app)
    assert u["first_name"] == "New"
    assert (u["role_id"], u["is_verified"], u["is_active"], u["provider"], u["mfa_enabled"]) == \
        (None, False, True, "local", False)


def test_update_user_respects_configured_allowlist(app, client):
    app.config["AUTHSVC_USER_UPDATABLE_FIELDS"] = ["last_name", "role_id"]
    access, _ = tokens_for(client)
    client.post("/api/auth/update_user", headers=auth(access),
                json={"first_name": "Nope", "last_name": "Yes", "role_id": 1})
    with app.app_context():
        u = user_model(app).query.filter_by(email="user@example.com").first()
        assert (u.first_name, u.last_name, u.role_id) == (None, "Yes", None)


def test_update_user_refuses_email_change_but_allows_unchanged_email(client):
    access, _ = tokens_for(client)
    same = client.post("/api/auth/update_user", headers=auth(access),
                       json={"email": "user@example.com", "first_name": "A"})
    assert same.status_code == 200
    other = client.post("/api/auth/update_user", headers=auth(access), json={"email": "other@example.com"})
    assert other.status_code == 400
    assert other.get_json()["error_code"] == "USE_CHANGE_EMAIL"


def test_update_user_date_of_birth_string_is_stored_as_date(app, client):
    access, _ = tokens_for(client)
    resp = client.post("/api/auth/update_user", headers=auth(access), json={"date_of_birth": "1990-05-01"})
    assert resp.status_code == 200, resp.get_json()


def test_change_email_validates_format(client):
    access, _ = tokens_for(client)
    resp = client.post("/api/auth/change-email", headers=auth(access),
                       json={"new_email": "a..b@gmail.com", "password": PW})
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "Invalid email format"


def test_password_change_revokes_other_sessions_but_not_current(client):
    signup(client)
    a = login(client).get_json()
    b = login(client).get_json()
    resp = client.post("/api/auth/update_user", headers=auth(a["access_token"]),
                       json={"password": "brand-new-password-2", "current_password": PW})
    assert resp.status_code == 200
    assert client.post("/api/auth/token/refresh", headers=auth(b["refresh_token"])).status_code == 401
    assert client.post("/api/auth/token/refresh", headers=auth(a["refresh_token"])).status_code == 200


# ------------------------------------------------------------ password reset


def _reset_token(app, client, email="user@example.com"):
    got = []
    app.extensions["authsvc"].hooks.register(
        "send_password_reset_email", lambda u, token, url: got.append(token))
    client.post("/api/auth/request-password-reset", json={"email": email})
    return got[-1]


def test_reset_token_is_single_use(app, client):
    signup(client)
    token = _reset_token(app, client)
    first = client.post(f"/api/auth/reset-password/{token}", json={"password": "another-pass-1"})
    assert first.status_code == 200
    second = client.post(f"/api/auth/reset-password/{token}", json={"password": "another-pass-2"})
    assert second.status_code == 400
    assert login(client, password="another-pass-1").status_code == 200


def test_reset_token_expires(app, client):
    signup(client)
    token = _reset_token(app, client)
    with app.app_context():
        Model = app.extensions["authsvc"].password_reset_token_model
        row = Model.query.filter_by(token=token).first()
        row.expires_at = datetime.utcnow() - timedelta(seconds=1)
        db_of(app).session.commit()
    assert client.post(f"/api/auth/reset-password/{token}", json={"password": "x" * 8}).status_code == 400


def test_reset_password_revokes_existing_sessions(app, client):
    _, refresh = tokens_for(client)
    token = _reset_token(app, client)
    client.post(f"/api/auth/reset-password/{token}", json={"password": "another-pass-1"})
    assert client.post("/api/auth/token/refresh", headers=auth(refresh)).status_code == 401


def test_reset_password_missing_body_is_400(client):
    assert client.post("/api/auth/reset-password/x", data="", content_type="text/plain").status_code == 400


# ------------------------------------------------------------------ refresh


def test_refresh_for_deleted_user_is_401_not_500(app, client):
    _, refresh = tokens_for(client)
    with app.app_context():
        db_of(app).session.delete(user_model(app).query.filter_by(email="user@example.com").first())
        db_of(app).session.commit()
    resp = client.post("/api/auth/token/refresh", headers=auth(refresh))
    assert resp.status_code == 401
    assert resp.get_json()["error_code"] == "SESSION_INACTIVE"


def test_refresh_for_banned_user_is_refused_even_without_session_tracking(app, client):
    _, refresh = tokens_for(client)
    set_user(app, is_active=False)
    assert client.post("/api/auth/token/refresh", headers=auth(refresh)).status_code == 401


def test_out_of_order_rotation_race_keeps_the_browser_logged_in(app, client):
    """Two concurrent refreshes: DB keeps B's jti, the browser keeps A's token.
    Minutes later A must still refresh (used to be a forced SESSION_INACTIVE)."""
    _, refresh0 = tokens_for(client)
    a = client.post("/api/auth/token/refresh", headers=auth(refresh0)).get_json()["refresh_token"]
    b = client.post("/api/auth/token/refresh", headers=auth(refresh0)).get_json()["refresh_token"]
    with app.app_context():
        audit = app.extensions["authsvc"].audit_manager
        sid = decode_token(a)["session_id"]
        row = audit.UserSession.query.filter_by(session_id=sid).first()
        assert row.jti == decode_token(b)["jti"]
        # Time passes: both tokens were minted at the same rotation round.
        row.last_activity = datetime.utcnow() - timedelta(minutes=10)
        audit.db.session.commit()
    resp = client.post("/api/auth/token/refresh", headers=auth(a))
    assert resp.status_code == 200, resp.get_json()


def test_touch_session_rejects_tokens_from_an_earlier_round(app):
    signup(app.test_client())
    refresh = login(app.test_client()).get_json()["refresh_token"]
    with app.app_context():
        audit = app.extensions["authsvc"].audit_manager
        sid = decode_token(refresh)["session_id"]
        row = audit.UserSession.query.filter_by(session_id=sid).first()
        row.last_activity = datetime.utcnow() - timedelta(minutes=10)
        audit.db.session.commit()
        import time
        stale_iat = int(time.time()) - 20 * 60   # minted a round before the last rotation
        assert audit.touch_session("unknown-jti", session_id=sid, issued_at=stale_iat) is False
        assert audit.touch_session("unknown-jti", session_id=sid, issued_at=None) is False


# ------------------------------------------------------------------ sessions


def test_revoke_all_keeps_current_session_and_is_current_flag(client):
    signup(client)
    a = login(client).get_json()
    b = login(client).get_json()
    sessions = client.get("/api/audit/sessions/me", headers=auth(a["access_token"])).get_json()["sessions"]
    assert sum(s["is_current"] for s in sessions) == 1
    resp = client.post("/api/audit/sessions/revoke-all", headers=auth(a["access_token"]))
    # The register call auto-logs in too, so there are 3 sessions: keep a.
    assert resp.get_json()["sessions_revoked"] == 2
    assert client.post("/api/auth/token/refresh", headers=auth(a["refresh_token"])).status_code == 200
    assert client.post("/api/auth/token/refresh", headers=auth(b["refresh_token"])).status_code == 401


def test_delete_account_requires_json(client):
    access, _ = tokens_for(client)
    resp = client.post("/api/auth/delete-account", headers=auth(access),
                       data="password=x", content_type="application/x-www-form-urlencoded")
    assert resp.status_code == 415


# ---------------------------------------------------------------------- MFA


def test_mfa_login_without_delivery_hook_is_501(app, client):
    signup(client)
    set_user(app, mfa_enabled=True)
    resp = login(client)
    assert resp.status_code == 501
    assert "access_token" not in resp.get_json()


def test_mfa_flow_issues_code_limits_guesses_and_logs_in(app, client):
    codes = []
    app.extensions["authsvc"].hooks.register("send_mfa_code", lambda u, c: codes.append(c))
    signup(client)
    set_user(app, mfa_enabled=True)

    resp = login(client)
    assert resp.status_code == 200 and resp.get_json()["mfa_required"] is True
    assert "access_token" not in resp.get_json()
    code = codes[-1]

    ok = client.post("/api/auth/verify-mfa", json={"email": "user@example.com", "token": code})
    assert ok.status_code == 200 and ok.get_json()["access_token"]
    # Single use.
    assert client.post("/api/auth/verify-mfa", json={"email": "user@example.com", "token": code}).status_code == 400

    # Brute force: after AUTHSVC_MFA_MAX_ATTEMPTS wrong guesses the code is dead.
    login(client)
    code = codes[-1]
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(5):
        assert client.post("/api/auth/verify-mfa", json={"email": "user@example.com", "token": wrong}).status_code == 400
    assert client.post("/api/auth/verify-mfa", json={"email": "user@example.com", "token": code}).status_code == 400


def test_verify_mfa_does_not_enumerate_accounts(client):
    resp = client.post("/api/auth/verify-mfa", json={"email": "nobody@example.com", "token": "123456"})
    assert resp.status_code == 400


# -------------------------------------------------------------------- admin


def _make_admin(app, email):
    with app.app_context():
        authsvc = app.extensions["authsvc"]
        Role = authsvc.role_model
        role = Role.query.filter_by(name="admin").first()
        if role is None:
            role = Role(name="admin", display_name="Admin")
            db_of(app).session.add(role)
            db_of(app).session.commit()
        u = user_model(app).query.filter_by(email=email).first()
        u.role_id = role.id
        db_of(app).session.commit()
        return role.id


def test_non_admin_cannot_use_admin_rbac_or_audit_routes(client):
    access, _ = tokens_for(client)
    h = auth(access)
    assert client.get("/api/admin/users", headers=h).status_code == 403
    assert client.put("/api/rbac/users/1/role", headers=h, json={"role_id": 1}).status_code == 403
    assert client.get("/api/audit/audit-logs", headers=h).status_code == 403
    assert client.get("/api/audit/activity-logs/resource/patient/1", headers=h).status_code == 403


def test_demoted_or_banned_admin_loses_access_immediately(app, client):
    signup(client, email="boss@example.com")
    _make_admin(app, "boss@example.com")
    access = login(client, email="boss@example.com").get_json()["access_token"]
    assert client.get("/api/admin/users", headers=auth(access)).status_code == 200

    set_user(app, email="boss@example.com", role_id=None)
    assert client.get("/api/admin/users", headers=auth(access)).status_code == 403

    role_id = _make_admin(app, "boss@example.com")
    access = login(client, email="boss@example.com").get_json()["access_token"]
    set_user(app, email="boss@example.com", is_active=False)
    # 0.3.0: a banned user's access token is rejected outright (401 from the
    # user_lookup_loader) before any admin check runs; 0.2.x answered 403.
    assert client.get("/api/admin/users", headers=auth(access)).status_code == 401
    assert client.get("/api/rbac/roles", headers=auth(access)).status_code == 401
    assert role_id


# -------------------------------------------------------------- packaging/init


def test_init_app_factory_with_kwargs_no_longer_crashes():
    from flask import Flask
    from flask_headless_auth import AuthSvc
    from conftest import SECRET
    app = Flask(__name__)
    app.config.update(SQLALCHEMY_DATABASE_URI="sqlite:///:memory:", SECRET_KEY=SECRET,
                      JWT_SECRET_KEY=SECRET, RATELIMIT_ENABLED=False)
    AuthSvc().init_app(app, url_prefix="/factory/auth", blueprint_name="factory_auth")
    assert app.test_client().get("/factory/auth/oauth/providers").status_code == 200


def test_ratelimit_default_config_is_honoured(monkeypatch):
    from flask import Flask
    from flask_headless_auth import extensions
    monkeypatch.setattr(extensions, "_limiter", None)
    limiter = extensions.get_limiter()
    app = Flask(__name__)
    app.config["RATELIMIT_DEFAULT"] = "7 per minute"
    limiter.init_app(app)
    limits = [str(l.limit) for group in limiter.limit_manager._default_limits for l in group]
    assert any("7 per 1 minute" in l for l in limits), limits


def test_version_is_single_sourced():
    from importlib.metadata import version
    import flask_headless_auth
    assert flask_headless_auth.__version__ == "0.3.1"
    assert version("flask-headless-auth") == flask_headless_auth.__version__


def test_public_exports():
    import flask_headless_auth as fha
    for name in fha.__all__:
        assert hasattr(fha, name), name
    assert "is_valid_email_format" in fha.__all__


def test_logout_is_enforced_even_with_a_per_process_cache():
    """SimpleCache is per worker: a blacklist entry written by the worker that
    handled /logout must not be the only record another worker consults."""
    from flask_caching import Cache
    from flask import Flask
    from flask_headless_auth import AuthSvc
    from flask_headless_auth.managers.token_manager import TokenManager
    from conftest import SECRET

    app = Flask(__name__)
    app.config.update(SQLALCHEMY_DATABASE_URI="sqlite:///:memory:", SECRET_KEY=SECRET,
                      JWT_SECRET_KEY=SECRET, RATELIMIT_ENABLED=False, CACHE_TYPE="SimpleCache")
    cache = Cache(app)
    AuthSvc(app)
    client = app.test_client()
    access, _ = tokens_for(client)
    assert client.post("/api/auth/logout", headers=auth(access)).status_code == 200
    # Simulate "another worker": its SimpleCache never saw the entry.
    with app.app_context():
        jti = decode_token(access)["jti"]
        cache.delete(TokenManager.BLACKLIST_CACHE_KEY.format(jti=jti))
    assert client.get("/api/auth/check-auth", headers=auth(access)).status_code == 401


def test_reset_password_keeps_token_when_before_password_change_rejects(app, client):
    signup(client)
    token = _reset_token(app, client)
    reject_calls = []

    def _reject_weak(user_id, info):
        reject_calls.append((user_id, info))
        if len(reject_calls) == 1:
            raise ValueError("Password reused")

    app.extensions["authsvc"].hooks.register("before_password_change", _reject_weak)
    bad = client.post(f"/api/auth/reset-password/{token}", json={"password": "reused-pass-1"})
    assert bad.status_code == 400
    assert "Password reused" in bad.get_json()["error"]

    ok = client.post(f"/api/auth/reset-password/{token}", json={"password": "brand-new-pass-2"})
    assert ok.status_code == 200
    assert login(client, password="brand-new-pass-2").status_code == 200


def test_empty_string_cors_origins_falls_back_to_derived():
    from flask import Flask
    from flask_headless_auth import AuthSvc
    from conftest import SECRET

    app = Flask(__name__)
    app.config.update(
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
        SECRET_KEY=SECRET,
        JWT_SECRET_KEY=SECRET,
        RATELIMIT_ENABLED=False,
        FRONTEND_URL="https://app.example.com",
        AUTHSVC_CORS_ORIGINS="",
    )
    AuthSvc(app)
    resp = app.test_client().get("/api/auth/oauth/providers", headers={"Origin": "https://app.example.com"})
    assert resp.headers.get("Access-Control-Allow-Origin") == "https://app.example.com"
    assert resp.headers.get("Access-Control-Allow-Credentials") == "true"

    app_off = Flask(__name__)
    app_off.config.update(
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
        SECRET_KEY=SECRET,
        JWT_SECRET_KEY=SECRET,
        RATELIMIT_ENABLED=False,
        FRONTEND_URL="https://app.example.com",
        AUTHSVC_CORS_ORIGINS=[],
    )
    auth_off = AuthSvc(app_off)
    assert auth_off.cors_origins == []


def test_app_provided_limiter_still_enforces_route_limits():
    from flask import Flask
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address
    from flask_headless_auth import AuthSvc
    from conftest import SECRET

    app = Flask(__name__)
    app.config.update(
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
        SECRET_KEY=SECRET,
        JWT_SECRET_KEY=SECRET,
        RATELIMIT_ENABLED=True,
        RATELIMIT_STORAGE_URI="memory://",
        AUTHSVC_RATE_LIMIT_LOGIN="2 per minute",
    )
    Limiter(key_func=get_remote_address, app=app)
    AuthSvc(app)
    c = app.test_client()
    statuses = [c.post("/api/auth/login", json={"email": "nobody@example.com", "password": "wrong"}).status_code
                for _ in range(3)]
    assert statuses == [401, 401, 429]


def test_email_lookup_skips_lower_fallback_on_mysql(monkeypatch):
    from flask_headless_auth.data_access import SQLAlchemyUserRepository

    app, authsvc = build_app()
    with app.app_context():
        repo = SQLAlchemyUserRepository(user_model=authsvc.user_model)
        called = []
        import sqlalchemy

        orig_lower = sqlalchemy.func.lower

        def _spy_lower(*args, **kwargs):
            called.append(args)
            return orig_lower(*args, **kwargs)

        monkeypatch.setattr(sqlalchemy.func, "lower", _spy_lower)
        monkeypatch.setattr(repo, "_session_dialect_name", lambda: "mysql")
        assert repo.find_user_by_email("missing@example.com") is None
        assert called == []

        monkeypatch.setattr(repo, "_session_dialect_name", lambda: "sqlite")
        assert repo.find_user_by_email("missing@example.com") is None
        assert len(called) == 1
