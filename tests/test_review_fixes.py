"""Regression tests for the 0.3.0 adversarial-review fixes (one section per finding)."""

import logging
import time
from datetime import datetime, timedelta
from urllib.parse import quote, urlsplit, parse_qs

import pytest
from flask import jsonify
from flask_jwt_extended import create_access_token, create_refresh_token, decode_token, jwt_required

from conftest import build_app, signup, login, user_model, db_of, query_of, fragment_of, BROWSER_UA
from test_oauth_flows import (
    oauth_app, make_state, google_callback, bind_state, _fake_google_client,
    FRONTEND, CALLBACK_URL,
)
from flask_headless_auth.managers import oauth_manager as om

PW = "correct-horse-battery-1"


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def tokens(client, email="user@example.com", password=PW, **kw):
    body = login(client, email=email, password=password, **kw).get_json()
    return body["access_token"], body["refresh_token"]


def set_user(app, who, **fields):
    with app.app_context():
        u = user_model(app).query.filter_by(email=who).first()
        for k, v in fields.items():
            setattr(u, k, v)
        db_of(app).session.commit()


def get_user(app, email):
    with app.app_context():
        return user_model(app).query.filter_by(email=email).first()


@pytest.fixture
def app():
    app, _ = build_app()
    return app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def identity(monkeypatch):
    """The Google identity the fake provider 'returns'."""
    ident = {"email": "oauth@example.com"}

    def _fetch(self, code):
        email = ident["email"]
        return email, {"email": email, "provider": "google", "role_id": 2, "is_verified": True}

    monkeypatch.setattr(om.OAuthManager, "_fetch_google_identity", _fetch)
    return ident


# ------------------------------------------------- 1. identity (id claim + email match)


def test_token_for_changed_email_does_not_resolve_to_new_owner_of_the_address(app, client):
    signup(client, email="alice@example.com")
    access, refresh = tokens(client, email="alice@example.com")
    # The email changes outside the change-email route (admin tool, app code),
    # so no session revocation is involved: only identity resolution.
    set_user(app, "alice@example.com", email="alice2@example.com")
    signup(client, email="alice@example.com", password="mallory-password-1")

    assert client.get("/api/auth/user/@me", headers=auth(access)).status_code == 401
    resp = client.post("/api/auth/token/refresh", headers=auth(refresh))
    assert resp.status_code == 401
    assert resp.get_json()["error_code"] == "SESSION_INACTIVE"


def test_change_email_revokes_old_tokens_and_issues_working_new_ones(app, client):
    signup(client, email="bob@example.com")
    access, refresh = tokens(client, email="bob@example.com")
    resp = client.post("/api/auth/change-email", headers=auth(access),
                       json={"new_email": "bob2@example.com", "password": PW})
    assert resp.status_code == 200, resp.get_json()
    new_access = resp.get_json()["access_token"]

    # The freed address is registered by somebody else.
    signup(client, email="bob@example.com", password="mallory-password-1")
    assert client.get("/api/auth/user/@me", headers=auth(access)).status_code == 401
    assert client.post("/api/auth/token/refresh", headers=auth(refresh)).status_code == 401

    me = client.get("/api/auth/user/@me", headers=auth(new_access))
    assert me.status_code == 200
    assert me.get_json()["user"]["email"] == "bob2@example.com"


def test_legacy_token_without_id_claim_falls_back_to_email(app, client):
    signup(client, email="legacy@example.com")
    with app.app_context():
        token = create_access_token(identity="legacy@example.com")
    resp = client.get("/api/auth/user/@me", headers=auth(token))
    assert resp.status_code == 200
    assert resp.get_json()["user"]["email"] == "legacy@example.com"


def test_get_jwt_identity_is_still_the_email_and_current_user_helpers_work():
    from flask_jwt_extended import get_jwt_identity, current_user
    from flask_headless_auth import get_current_user

    app, _ = build_app()

    @app.route("/whoami")
    @jwt_required()
    def whoami():
        return jsonify(identity=get_jwt_identity(), helper=get_current_user()["email"],
                       model=current_user.email)

    client = app.test_client()
    signup(client, email="who@example.com")
    access, _ = tokens(client, email="who@example.com")
    assert client.get("/whoami", headers=auth(access)).get_json() == {
        "identity": "who@example.com", "helper": "who@example.com", "model": "who@example.com"}


def test_refresh_cannot_extend_another_users_session(app, client):
    signup(client, email="a@example.com")
    signup(client, email="b@example.com")
    tokens(client, email="b@example.com")  # B's session, freshly active
    with app.app_context():
        audit = app.extensions["authsvc"].audit_manager
        a = user_model(app).query.filter_by(email="a@example.com").first()
        b_session = audit.UserSession.query.filter_by(user_id=get_user(app, "b@example.com").id).first()
        forged = create_refresh_token(identity="a@example.com",
                                      additional_claims={"id": a.id, "session_id": b_session.session_id})
    resp = client.post("/api/auth/token/refresh", headers=auth(forged))
    assert resp.status_code == 401
    assert resp.get_json()["error_code"] == "SESSION_INACTIVE"


# --------------------------------------------- 2. OAuth vs an unverified password account


def test_oauth_takes_over_unverified_password_account(identity):
    app = oauth_app()
    client = app.test_client()
    events = []
    app.extensions["authsvc"].hooks.register(
        "on_oauth_account_takeover", lambda u, p: events.append((u["email"], p)))
    # An attacker pre-registers the victim's address (never verified).
    signup(client, email="oauth@example.com", password="attacker-password-1")
    attacker_access, attacker_refresh = tokens(client, email="oauth@example.com",
                                               password="attacker-password-1")

    resp = google_callback(client, make_state(app))
    assert "access_token=" in resp.headers["Location"] or resp.headers.getlist("Set-Cookie")

    u = get_user(app, "oauth@example.com")
    assert u.password_hash is None and u.is_verified is True
    assert events == [("oauth@example.com", "google")]
    # The attacker's session is gone and the password no longer works.
    assert client.get("/api/auth/user/@me", headers=auth(attacker_access)).status_code == 401
    assert client.post("/api/auth/token/refresh", headers=auth(attacker_refresh)).status_code == 401
    assert login(client, email="oauth@example.com", password="attacker-password-1").status_code == 401


def test_before_oauth_link_can_refuse_linking(identity):
    app = oauth_app()
    client = app.test_client()
    signup(client, email="oauth@example.com")
    seen = []

    def refuse(user, provider, profile):
        seen.append((user["email"], provider, profile["email"]))
        return False

    app.extensions["authsvc"].hooks.register("before_oauth_link", refuse)
    loc = google_callback(client, make_state(app)).headers["Location"]
    assert query_of(loc)["error"] == ["oauth_link_denied"]
    assert seen == [("oauth@example.com", "google", "oauth@example.com")]
    assert get_user(app, "oauth@example.com").password_hash  # untouched


def test_verified_password_account_keeps_its_password_on_oauth_login(identity):
    app = oauth_app()
    client = app.test_client()
    signup(client, email="oauth@example.com")
    set_user(app, "oauth@example.com", is_verified=True)
    google_callback(client, make_state(app))
    assert login(client, email="oauth@example.com").status_code == 200


# ----------------------------------------------------------------------------- 3. CORS


def test_cors_default_is_derived_allowlist_with_credentials():
    app = oauth_app()
    client = app.test_client()
    ok = client.get("/api/auth/oauth/providers", headers={"Origin": FRONTEND})
    assert ok.headers.get("Access-Control-Allow-Origin") == FRONTEND
    assert ok.headers.get("Access-Control-Allow-Credentials") == "true"
    assert "X-Request-ID" in ok.headers.get("Access-Control-Expose-Headers", "")

    evil = client.get("/api/auth/oauth/providers", headers={"Origin": "https://evil.example.com"})
    assert evil.headers.get("Access-Control-Allow-Origin") is None


def test_cors_preflight_allows_patch_and_extra_headers():
    app = oauth_app(AUTHSVC_CORS_EXTRA_ALLOW_HEADERS=["X-Tenant"])
    resp = app.test_client().options("/api/auth/user/@me", headers={
        "Origin": FRONTEND, "Access-Control-Request-Method": "PATCH",
        "Access-Control-Request-Headers": "X-Tenant, X-Request-ID"})
    assert "PATCH" in resp.headers.get("Access-Control-Allow-Methods", "")
    allowed = resp.headers.get("Access-Control-Allow-Headers", "").lower()
    assert "x-tenant" in allowed and "x-request-id" in allowed


def test_explicit_wildcard_cors_is_served_without_credentials(caplog):
    with caplog.at_level(logging.WARNING, logger="flask_headless_auth.core"):
        app, _ = build_app(AUTHSVC_CORS_ORIGINS="*")
    resp = app.test_client().get("/api/auth/oauth/providers", headers={"Origin": "https://any.example"})
    assert resp.headers.get("Access-Control-Allow-Origin") == "*"
    assert resp.headers.get("Access-Control-Allow-Credentials") is None
    assert "WITHOUT credentials" in caplog.text


# ---------------------------------------------------------- 4/5. MFA ticket + OAuth MFA


def _mfa_app(**config):
    app = oauth_app(**config)
    codes = []
    app.extensions["authsvc"].hooks.register("send_mfa_code", lambda user, code: codes.append(code))
    return app, codes


def test_login_returns_mfa_ticket_and_verify_accepts_every_field_name():
    app, codes = _mfa_app()
    client = app.test_client()
    signup(client, email="mfa@example.com")
    set_user(app, "mfa@example.com", mfa_enabled=True)

    for field in ("token", "mfa_token", "code"):
        body = login(client, email="mfa@example.com").get_json()
        assert body["mfa_required"] is True and body["mfa_ticket"]
        assert "access_token" not in body
        resp = client.post("/api/auth/verify-mfa",
                           json={"mfa_ticket": body["mfa_ticket"], field: codes[-1]})
        assert resp.status_code == 200, (field, resp.get_json())
        assert resp.get_json()["access_token"]
        assert resp.get_json()["expires_in"] > 0

    # Legacy clients: email + token.
    login(client, email="mfa@example.com")
    resp = client.post("/api/auth/verify-mfa", json={"email": "MFA@example.com", "token": codes[-1]})
    assert resp.status_code == 200


def test_verify_mfa_rejects_forged_ticket():
    app, codes = _mfa_app()
    client = app.test_client()
    signup(client, email="mfa@example.com")
    set_user(app, "mfa@example.com", mfa_enabled=True)
    login(client, email="mfa@example.com")
    resp = client.post("/api/auth/verify-mfa", json={"mfa_ticket": "forged", "code": codes[-1]})
    assert resp.status_code == 400
    assert resp.get_json()["code"] == "mfa_ticket_invalid"


@pytest.mark.parametrize("transport,where", [("query", "query"), ("fragment", "fragment")])
def test_oauth_callback_for_mfa_user_sends_ticket_not_tokens(identity, transport, where):
    app, codes = _mfa_app(AUTHSVC_TOKEN_DELIVERY="dual", AUTHSVC_OAUTH_TOKEN_TRANSPORT=transport)
    client = app.test_client()
    google_callback(client, make_state(app))                    # creates the account
    set_user(app, "oauth@example.com", mfa_enabled=True)
    resp = google_callback(client, make_state(app), **{"User-Agent": BROWSER_UA})
    loc = resp.headers["Location"]
    params = query_of(loc) if where == "query" else fragment_of(loc)
    assert params["mfa_required"] == ["1"] and params["mfa_ticket"][0]
    assert "access_token" not in loc and "refresh_token" not in loc
    assert query_of(loc)["oauth_nonce"] == ["n0nce-+42"]
    assert not [c for c in resp.headers.getlist("Set-Cookie") if "token_cookie=" in c and "Max-Age=0" not in c]

    ok = client.post("/api/auth/verify-mfa", json={"mfa_ticket": params["mfa_ticket"][0], "code": codes[-1]})
    assert ok.status_code == 200 and ok.get_json()["access_token"]


def test_oauth_cookies_only_browser_mfa_user_gets_no_cookies(identity):
    app, codes = _mfa_app(AUTHSVC_TOKEN_DELIVERY="cookies_only")
    client = app.test_client()
    google_callback(client, make_state(app))
    set_user(app, "oauth@example.com", mfa_enabled=True)
    resp = google_callback(client, make_state(app), **{"User-Agent": BROWSER_UA})
    assert "access_token_cookie=" not in " ".join(resp.headers.getlist("Set-Cookie"))
    assert query_of(resp.headers["Location"])["mfa_required"] == ["1"]


def test_oauth_exchange_for_mfa_user_returns_ticket(identity):
    app, codes = _mfa_app(AUTHSVC_TOKEN_DELIVERY="body_only", AUTHSVC_OAUTH_TOKEN_TRANSPORT="code")
    client = app.test_client()
    google_callback(client, make_state(app))
    set_user(app, "oauth@example.com", mfa_enabled=True)
    code = query_of(google_callback(client, make_state(app)).headers["Location"])["oauth_code"][0]
    body = client.post("/api/auth/oauth/exchange", json={"code": code}).get_json()
    assert body["mfa_required"] is True and body["mfa_ticket"] and "access_token" not in body
    assert codes


# ------------------------------------------------------- 6. login CSRF (state binding) + PKCE


def test_login_sets_binding_cookie_and_sends_pkce(monkeypatch):
    fake = _fake_google_client(monkeypatch)
    app = oauth_app()
    resp = app.test_client().get(f"/api/auth/login/google?redirect_uri={quote(CALLBACK_URL)}")
    cookie = next(c for c in resp.headers.getlist("Set-Cookie") if c.startswith("authsvc_oauth_"))
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Path=/api/auth" in cookie
    assert fake.calls[-1]["code_challenge_method"] == "S256" and fake.calls[-1]["code_challenge"]


def test_callback_without_binding_cookie_is_rejected(identity):
    app = oauth_app()
    resp = google_callback(app.test_client(), make_state(app), bind=False)
    assert query_of(resp.headers["Location"])["error"] == ["oauth_state_invalid"]


def test_callback_with_another_flows_cookie_is_rejected(identity):
    app = oauth_app()
    client = app.test_client()
    attacker_state, victim_state = make_state(app), make_state(app)
    bind_state(client, victim_state)
    resp = client.get(f"/api/auth/auth/google/callback?state={quote(attacker_state)}&code=abc")
    assert query_of(resp.headers["Location"])["error"] == ["oauth_state_invalid"]


def test_binding_can_be_disabled(identity):
    app = oauth_app(AUTHSVC_OAUTH_BIND_STATE_TO_BROWSER=False, AUTHSVC_TOKEN_DELIVERY="body_only")
    resp = google_callback(app.test_client(), make_state(app), bind=False)
    assert "access_token=" in resp.headers["Location"]


def test_pkce_verifier_reaches_the_token_request(monkeypatch):
    import hashlib, base64
    fake = _fake_google_client(monkeypatch)
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="body_only")
    client = app.test_client()
    login_resp = client.get(f"/api/auth/login/google?redirect_uri={quote(CALLBACK_URL)}")
    state = query_of(login_resp.headers["Location"])["state"][0]
    challenge = fake.calls[-1]["code_challenge"]

    sent = {}

    class Resp:
        def __init__(self, data):
            self.status_code, self._data, self.text = 200, data, ""

        def json(self):
            return self._data

    def post(url, data=None, **kw):
        sent.update(data)
        return Resp({"access_token": "x"})

    monkeypatch.setattr(om.requests, "post", post)
    monkeypatch.setattr(om.requests, "get", lambda *a, **kw: Resp(
        {"email": "pkce@example.com", "verified_email": True}))
    resp = client.get(f"/api/auth/auth/google/callback?state={quote(state)}&code=abc")
    assert "access_token=" in resp.headers["Location"], resp.headers["Location"]
    digest = base64.urlsafe_b64encode(hashlib.sha256(sent["code_verifier"].encode()).digest()).rstrip(b"=")
    assert digest.decode() == challenge
    # The binding cookie is single use.
    assert any(c.startswith("authsvc_oauth_") and "Max-Age=0" in c for c in resp.headers.getlist("Set-Cookie"))


# ------------------------------------------------------------- 7. session revocation


def test_logout_blacklists_refresh_token_even_without_session_tracking(app, client):
    del app.extensions["authsvc"].audit_manager   # what AUTHSVC_ENABLE_AUDIT=False leaves
    signup(client)
    access, refresh = tokens(client)
    out = client.post("/api/auth/logout", headers=auth(access), json={"refresh_token": refresh})
    assert out.status_code == 200
    assert client.post("/api/auth/token/refresh", headers=auth(refresh)).status_code == 401


def test_logout_blacklists_refresh_cookie(app):
    app.config["AUTHSVC_TOKEN_DELIVERY"] = "dual"
    del app.extensions["authsvc"].audit_manager
    client = app.test_client()
    signup(client)
    resp = login(client, headers={"User-Agent": BROWSER_UA})
    refresh = resp.get_json()["refresh_token"]
    client.post("/api/auth/logout", headers={"User-Agent": BROWSER_UA})
    assert client.post("/api/auth/token/refresh", headers=auth(refresh)).status_code == 401


def test_revoked_session_kills_its_access_token(app, client):
    signup(client)
    access, _ = tokens(client)
    assert client.get("/api/auth/user/@me", headers=auth(access)).status_code == 200
    with app.app_context():
        uid = get_user(app, "user@example.com").id
        app.extensions["authsvc"].audit_manager.revoke_all_user_sessions(uid, reason="admin")
    resp = client.get("/api/auth/user/@me", headers=auth(access))
    assert resp.status_code == 401
    assert resp.get_json()["code"] == "token_revoked"


def test_session_revoked_in_another_worker_is_seen_after_cache_window(app, client):
    app.config["AUTHSVC_SESSION_CHECK_CACHE_SECONDS"] = 0
    signup(client)
    access, _ = tokens(client)
    client.get("/api/auth/user/@me", headers=auth(access))
    with app.app_context():
        audit = app.extensions["authsvc"].audit_manager
        for row in audit.UserSession.query.all():
            row.revoked = True             # written by "another process"
        db_of(app).session.commit()
    assert client.get("/api/auth/user/@me", headers=auth(access)).status_code == 401


def test_banned_user_access_token_stops_working(app, client):
    signup(client)
    access, _ = tokens(client)
    set_user(app, "user@example.com", is_active=False)
    resp = client.get("/api/auth/check-auth", headers=auth(access))
    assert resp.status_code == 401
    assert resp.get_json()["error_code"] == "SESSION_INACTIVE"


def test_refresh_enforces_hard_session_timeout():
    app, _ = build_app(AUTHSVC_SESSION_TIMEOUT_MINUTES=60)
    client = app.test_client()
    signup(client)
    _, refresh = tokens(client)
    with app.app_context():
        audit = app.extensions["authsvc"].audit_manager
        for row in audit.UserSession.query.all():
            row.expires_at = datetime.utcnow() - timedelta(minutes=1)
        db_of(app).session.commit()
    resp = client.post("/api/auth/token/refresh", headers=auth(refresh))
    assert resp.status_code == 401
    assert resp.get_json()["error_code"] == "SESSION_INACTIVE"


# --------------------------------------------------------------- 8. brute force + limits


def test_failed_logins_are_counted_per_account_across_ips():
    app, _ = build_app(AUTHSVC_MAX_LOGIN_ATTEMPTS=100, AUTHSVC_MAX_LOGIN_ATTEMPTS_PER_ACCOUNT=3)
    client = app.test_client()
    signup(client)
    for i in range(3):
        login(client, password="wrong", environ_base={"REMOTE_ADDR": f"10.0.0.{i}"})
    resp = login(client, environ_base={"REMOTE_ADDR": "10.0.0.99"})
    assert resp.status_code == 429
    assert resp.get_json()["code"] == "too_many_attempts"


def test_route_rate_limit_returns_json_429_and_can_be_disabled():
    app, _ = build_app(RATELIMIT_ENABLED=True, AUTHSVC_RATE_LIMIT_LOGIN="2 per minute")
    client = app.test_client()
    env = {"REMOTE_ADDR": "198.51.100.7"}
    statuses = [login(client, password="x", environ_base=env).status_code for _ in range(3)]
    assert statuses[:2] == [401, 401] and statuses[2] == 429
    body = login(client, password="x", environ_base=env).get_json()
    assert body["code"] == "rate_limited" and body["error"] == "rate_limited" and body["message"]

    app.config["AUTHSVC_RATE_LIMIT_LOGIN"] = None
    assert login(client, password="x", environ_base=env).status_code == 401


def test_password_reset_has_per_recipient_cooldown(app, client):
    sent = []
    app.extensions["authsvc"].hooks.register(
        "send_password_reset_email", lambda user, token, url: sent.append(token))
    signup(client)
    for _ in range(3):
        resp = client.post("/api/auth/request-password-reset", json={"email": "user@example.com"})
        assert resp.status_code == 200
    assert len(sent) == 1


# ----------------------------------------------------- 9. silent drops and fallbacks


def test_rejected_redirect_keeps_the_popup_nonce(monkeypatch):
    from flask_headless_auth.oauth.stateless_handler import StatelessOAuthStateHandler
    _fake_google_client(monkeypatch)
    app = oauth_app()
    resp = app.test_client().get(
        "/api/auth/login/google?redirect_uri=" + quote("https://preview.example.net/cb?oauth_nonce=abc123"))
    state = query_of(resp.headers["Location"])["state"][0]
    with app.test_request_context():
        assert StatelessOAuthStateHandler().get_state_data(state)["redirect_uri"] == FRONTEND + "/?oauth_nonce=abc123"


def test_ignored_signup_and_update_fields_are_logged(app, client, caplog):
    with caplog.at_level(logging.WARNING, logger="flask_headless_auth.managers.user_manager"):
        signup(client, plan="enterprise", first_name="Ann")
    assert "/register ignored fields" in caplog.text and "'plan'" in caplog.text
    access, _ = tokens(client)
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="flask_headless_auth.managers.user_manager"):
        client.post("/api/auth/update_user", headers=auth(access), json={"role_id": 1, "bio": "hi"})
    assert "/update_user ignored fields" in caplog.text and "'role_id'" in caplog.text


def test_extra_field_allowlists():
    app, _ = build_app(AUTHSVC_USER_UPDATABLE_FIELDS=["first_name", "last_name"],
                       AUTHSVC_USER_EXTRA_UPDATABLE_FIELDS=["bio"],
                       AUTHSVC_SIGNUP_EXTRA_FIELDS=["occupation"])
    client = app.test_client()
    signup(client, bio="at signup", occupation="pilot", city="Oslo")
    u = get_user(app, "user@example.com")
    assert (u.bio, u.occupation, u.city) == ("at signup", "pilot", None)
    access, _ = tokens(client)
    client.post("/api/auth/update_user", headers=auth(access), json={"bio": "later", "occupation": "x"})
    u = get_user(app, "user@example.com")
    assert (u.bio, u.occupation) == ("later", "pilot")


def test_startup_warns_when_only_post_login_origin_is_allowed(caplog):
    with caplog.at_level(logging.WARNING, logger="flask_headless_auth.core"):
        build_app(POST_LOGIN_REDIRECT_URL="https://app.example.com")
    assert "AUTHSVC_ALLOWED_REDIRECT_ORIGINS is not set" in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="flask_headless_auth.core"):
        build_app(AUTHSVC_ALLOWED_REDIRECT_ORIGINS=["https://app.example.com"])
    assert "AUTHSVC_ALLOWED_REDIRECT_ORIGINS is not set" not in caplog.text


# ------------------------------------------------------------- 10. before_signup overrides


def test_before_signup_value_equal_to_client_value_is_kept(app, client):
    app.extensions["authsvc"].hooks.register("before_signup", lambda data: data.__setitem__("role_id", 7))
    signup(client, role_id=7)
    assert get_user(app, "user@example.com").role_id == 7


def test_before_signup_may_return_overrides_and_client_cannot_self_assign(app, client):
    app.extensions["authsvc"].hooks.register("before_signup", lambda data: {"occupation": "staff"})
    signup(client, role_id=1, occupation="ceo")
    u = get_user(app, "user@example.com")
    assert u.role_id is None and u.occupation == "staff"


# ----------------------------------------------------------------- 11. email case


def test_emails_are_normalized_and_legacy_mixed_case_rows_still_match(app, client):
    signup(client, email="  Mixed.Case@Example.COM ")
    assert get_user(app, "mixed.case@example.com") is not None
    assert login(client, email="MIXED.case@example.com").status_code == 200
    assert signup(client, email="mixed.CASE@example.com").status_code == 400  # duplicate

    with app.app_context():
        repo = app.extensions["authsvc"].user_repository
        db_of(app).session.add(user_model(app)(email="Legacy@Example.com",
                                               password_hash=repo.set_password(PW)))
        db_of(app).session.commit()
    assert login(client, email="legacy@example.com").status_code == 200
    access, _ = tokens(client, email="legacy@example.com")
    assert client.get("/api/auth/user/@me", headers=auth(access)).status_code == 200


def test_oauth_email_is_normalized(identity):
    identity["email"] = "Oauth.User@Example.com"
    app = oauth_app()
    google_callback(app.test_client(), make_state(app))
    assert get_user(app, "oauth.user@example.com") is not None


# -------------------------------------------------------------------- 12. RBAC


def test_role_decorators_read_role_from_database():
    from flask_headless_auth import role_required_authsvc
    app, _ = build_app()

    @app.route("/staff-only")
    @jwt_required()
    @role_required_authsvc(5)
    def staff_only():
        return "ok"

    client = app.test_client()
    signup(client)
    set_user(app, "user@example.com", role_id=5)
    access, _ = tokens(client)
    assert client.get("/staff-only", headers=auth(access)).status_code == 200
    set_user(app, "user@example.com", role_id=None)   # demoted; token still says 5
    resp = client.get("/staff-only", headers=auth(access))
    assert resp.status_code == 403
    assert resp.get_json()["code"] == "no_role" and resp.get_json()["msg"]


def test_custom_access_token_hook_cannot_override_reserved_claims(app, client):
    def hook(user, claims):
        claims.update(id=999, session_id="stolen", sub="admin@example.com", tenant_id="t1")
        return claims

    app.extensions["authsvc"].hooks.register("custom_access_token", hook)
    signup(client)
    access, _ = tokens(client)
    with app.app_context():
        claims = decode_token(access)
    assert claims["id"] == get_user(app, "user@example.com").id
    assert claims["sub"] == "user@example.com" and claims["session_id"] != "stolen"
    assert claims["tenant_id"] == "t1"


# ------------------------------------------------------------------ 13. OAuth details


def test_google_missing_verified_flag_needs_id_token_proof():
    import jwt as pyjwt
    check = om.OAuthManager._google_email_verified
    good = pyjwt.encode({"aud": "gid", "iss": "https://accounts.google.com",
                         "email": "g@example.com", "email_verified": True}, "k", algorithm="HS256")
    unverified = pyjwt.encode({"aud": "gid", "iss": "https://accounts.google.com",
                               "email": "g@example.com", "email_verified": False}, "k", algorithm="HS256")
    other_aud = pyjwt.encode({"aud": "someone-else", "iss": "https://accounts.google.com",
                              "email": "g@example.com", "email_verified": True}, "k", algorithm="HS256")
    assert check({"verified_email": True}, None, "gid", "g@example.com") is True
    assert check({"verified_email": False}, good, "gid", "g@example.com") is False
    assert check({}, None, "gid", "g@example.com") is False
    assert check({}, good, "gid", "g@example.com") is True
    assert check({}, unverified, "gid", "g@example.com") is False
    assert check({}, other_aud, "gid", "g@example.com") is False


def test_provider_credentials_are_stripped():
    from flask_headless_auth.oauth.providers import get_provider_credentials, is_provider_configured
    app, _ = build_app(GOOGLE_CLIENT_ID=" gid \n", GOOGLE_CLIENT_SECRET="secret\n")
    assert get_provider_credentials(app, "google") == ("gid", "secret")
    assert is_provider_configured(app, "google")


# ------------------------------------------------------------------- 14. login timing


def test_unknown_email_runs_a_dummy_password_check(app, client, monkeypatch):
    calls = []
    repo = app.extensions["authsvc"].user_repository
    monkeypatch.setattr(repo, "dummy_password_check", lambda pw: calls.append(pw) or False)
    assert login(client, email="nobody@example.com", password="guess").status_code == 401
    assert calls == ["guess"]


# ------------------------------------------------------------- 15. C2 expiry metadata


@pytest.mark.parametrize("mode,ua", [("cookies_only", BROWSER_UA), ("cookies_only", None),
                                     ("body_only", None), ("dual", BROWSER_UA)])
def test_token_responses_carry_expiry_in_every_mode(mode, ua):
    app, _ = build_app(AUTHSVC_TOKEN_DELIVERY=mode)
    client = app.test_client()
    headers = {"User-Agent": ua} if ua else {}
    reg = client.post("/api/auth/register", json={"email": "e@example.com", "password": PW}, headers=headers)
    body = login(client, email="e@example.com", headers=headers).get_json()
    now = int(time.time())
    for b in (reg.get_json(), body):
        assert 890 <= b["expires_in"] <= 900
        assert abs(b["access_token_expires_at"] - (now + 900)) <= 5
    refresh = client.post("/api/auth/token/refresh", headers=headers if ua else
                          {**headers, **auth(body["refresh_token"])})
    assert refresh.status_code == 200, refresh.get_json()
    assert refresh.get_json()["expires_in"] > 0 and refresh.get_json()["access_token_expires_at"]


# -------------------------------------------------------------- 16. burned code purge


def test_expired_burned_oauth_codes_can_be_purged(identity):
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="body_only", AUTHSVC_OAUTH_TOKEN_TRANSPORT="code")
    client = app.test_client()
    code = query_of(google_callback(client, make_state(app)).headers["Location"])["oauth_code"][0]
    assert client.post("/api/auth/oauth/exchange", json={"code": code}).status_code == 200
    auth_ext = app.extensions["authsvc"]
    with app.app_context():
        rows = auth_ext.blacklisted_token_model.query.filter(
            auth_ext.blacklisted_token_model.jti.like("oauth_code:%")).all()
        assert len(rows) == 1
        assert auth_ext.purge_expired_oauth_codes() == 0          # still fresh
        rows[0].created_at = datetime.utcnow() - timedelta(hours=1)
        db_of(app).session.commit()
        assert auth_ext.purge_expired_oauth_codes() == 1


# -------------------------------------------------------------- 17. extensibility


def test_on_user_created_fires_for_password_and_oauth_signups(identity):
    app = oauth_app()
    created = []
    app.extensions["authsvc"].hooks.register("on_user_created", lambda u, m: created.append((u["email"], m)))
    client = app.test_client()
    signup(client, email="local@example.com")
    google_callback(client, make_state(app))
    google_callback(client, make_state(app))          # returning user: no second event
    assert created == [("local@example.com", "password"), ("oauth@example.com", "google")]


def test_default_role_id_config_applies_to_oauth_and_local_signups(monkeypatch):
    def _fetch(self, code):
        return "r@example.com", {"email": "r@example.com", "provider": "google",
                                 "role_id": om._default_role_id_for_oauth(), "is_verified": True}

    monkeypatch.setattr(om.OAuthManager, "_fetch_google_identity", _fetch)
    app = oauth_app(AUTHSVC_DEFAULT_ROLE_ID=3)
    client = app.test_client()
    google_callback(client, make_state(app))
    signup(client, email="l@example.com")
    assert get_user(app, "r@example.com").role_id == 3
    assert get_user(app, "l@example.com").role_id == 3


def test_app_registered_oauth_provider_end_to_end(monkeypatch):
    from flask_headless_auth.oauth import providers
    app = oauth_app(GITEA_CLIENT_ID="cid", GITEA_CLIENT_SECRET="csecret", AUTHSVC_TOKEN_DELIVERY="body_only")
    auth_ext = app.extensions["authsvc"]
    try:
        auth_ext.register_oauth_provider(
            "gitea", authorize_url="https://git.example.com/login/oauth/authorize",
            token_url="https://git.example.com/login/oauth/access_token",
            userinfo_url="https://git.example.com/login/oauth/userinfo",
            profile_mapper=lambda info, tok: {"email": info["email"], "email_verified": True,
                                              "first_name": info.get("name", "")})
        client = app.test_client()
        assert client.get("/api/auth/oauth/providers").get_json()["providers"]["gitea"] is True
        start = client.get(f"/api/auth/login/gitea?redirect_uri={quote(CALLBACK_URL)}")
        assert start.status_code == 302
        target = urlsplit(start.headers["Location"])
        params = parse_qs(target.query)
        assert target.netloc == "git.example.com" and params["code_challenge_method"] == ["S256"]
        assert params["redirect_uri"][0].endswith("/api/auth/auth/gitea/callback")

        class Resp:
            def __init__(self, data):
                self.status_code, self._data, self.text = 200, data, ""

            def json(self):
                return self._data

        monkeypatch.setattr(om.requests, "post", lambda *a, **kw: Resp({"access_token": "t"}))
        monkeypatch.setattr(om.requests, "get", lambda *a, **kw: Resp({"email": "Git@Example.com", "name": "G"}))
        state = params["state"][0]
        cb = client.get(f"/api/auth/auth/gitea/callback?state={quote(state)}&code=c")
        assert "access_token=" in cb.headers["Location"], cb.headers["Location"]
        u = get_user(app, "git@example.com")
        assert u.provider == "gitea" and u.is_verified

        assert client.get("/api/auth/login/unknownprov").status_code == 404
        with pytest.raises(ValueError):
            auth_ext.register_oauth_provider("google", authorize_url="https://x", token_url="https://y")
    finally:
        providers.CUSTOM_PROVIDERS.pop("gitea", None)


def test_custom_user_repository_is_used():
    from flask_headless_auth.data_access import SQLAlchemyUserRepository
    seen = []

    class Repo(SQLAlchemyUserRepository):
        def find_user_by_email(self, email, include_password_hash=False):
            seen.append(email)
            return super().find_user_by_email(email, include_password_hash)

    from conftest import build_app as _build
    from flask_headless_auth import default_models  # noqa: F401
    probe, auth_probe = _build()
    repo = Repo(user_model=auth_probe.user_model,
                blacklisted_token_model=auth_probe.blacklisted_token_model,
                mfa_token_model=auth_probe.mfa_token_model,
                password_reset_token_model=auth_probe.password_reset_token_model,
                user_activity_log_model=auth_probe.user_activity_log_model)
    app, auth_ext = _build(authsvc_kwargs={"user_repository": repo})
    assert auth_ext.user_repository is repo
    signup(app.test_client(), email="repo@example.com")
    assert "repo@example.com" in seen


# ------------------------------------------------------------------ C1 error shape


def test_every_error_has_error_code_and_message(app, client):
    bad = client.post("/api/auth/register", json={"email": "x"})
    body = bad.get_json()
    assert body["error"] == "Email and password are required"
    assert body["code"] == "missing_credentials" and body["message"] == "Email and password are required"

    wrong = login(client, email="nobody@example.com", password="nope").get_json()
    assert wrong["code"] == "invalid_credentials" and wrong["message"] == "Invalid email or password"

    missing = client.get("/api/auth/user/@me").get_json()
    assert missing["code"] == "token_missing" and missing["msg"] and missing["message"]

    signup(client)
    access, _ = tokens(client)
    admin = client.get("/api/admin/users", headers=auth(access)).get_json()
    assert admin["error"] == "Admin access required" and admin["code"] == "forbidden"
