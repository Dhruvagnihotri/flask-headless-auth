"""OAuth: unconfigured providers, provider status, callback failures, token transport."""

import logging
import threading
import time
from urllib.parse import urlsplit, quote

import pytest
from flask import redirect

from conftest import build_app, query_of, fragment_of, user_model, db_of, BROWSER_UA
from flask_headless_auth.managers import oauth_manager as om
from flask_headless_auth.oauth.providers import oauth_clients
from flask_headless_auth.oauth.stateless_handler import StatelessOAuthStateHandler

FRONTEND = "https://app.example.com"
CALLBACK_URL = f"{FRONTEND}/auth/oauth-callback?oauth_nonce=n0nce-%2B42&keep=1"

GOOGLE = {"GOOGLE_CLIENT_ID": "gid", "GOOGLE_CLIENT_SECRET": "gsecret"}


def oauth_app(**config):
    base = dict(GOOGLE, POST_LOGIN_REDIRECT_URL=FRONTEND + "/",
                AUTHSVC_ALLOWED_REDIRECT_ORIGINS=[FRONTEND])
    base.update(config)
    app, auth = build_app(**base)
    return app


def make_state(app, redirect_uri=CALLBACK_URL, custom=None):
    with app.test_request_context():
        return StatelessOAuthStateHandler().save_state(redirect_uri, custom_data=custom)


@pytest.fixture
def fake_identity(monkeypatch):
    """Skip the network: the provider 'returns' this identity."""
    identity = {"email": "oauth@example.com"}

    def _fetch(self, code):
        email = identity["email"]
        return email, {"email": email, "provider": "google", "role_id": 2, "is_verified": True}

    monkeypatch.setattr(om.OAuthManager, "_fetch_google_identity", _fetch)
    return identity


def bind_state(client, state, code_verifier=None):
    """Give ``client`` the browser-binding cookie /login/google would have set."""
    with client.application.test_request_context():
        name, value = StatelessOAuthStateHandler().browser_binding_for(state, code_verifier)
    client.set_cookie(name, value, path="/api/auth")
    return name


def google_callback(client, state, bind=True, **headers):
    if bind:
        bind_state(client, state)
    return client.get(f"/api/auth/auth/google/callback?state={quote(state)}&code=abc",
                      headers=headers)


# ------------------------------------------------------------ provider status


def test_providers_endpoint_reports_configured_providers():
    app = oauth_app()
    resp = app.test_client().get("/api/auth/oauth/providers")
    assert resp.status_code == 200
    assert resp.get_json() == {"providers": {"google": True, "microsoft": False},
                               "enabled": ["google"]}
    assert "max-age=60" in resp.headers["Cache-Control"]


def test_providers_endpoint_all_false_when_oauth_disabled():
    # Flag flipped after init: default models are process-wide singletons, so
    # building a second app with a different ENABLE_* set in one test process
    # isn't representative.
    app = oauth_app()
    app.config["AUTHSVC_ENABLE_OAUTH"] = False
    body = app.test_client().get("/api/auth/oauth/providers").get_json()
    assert body == {"providers": {"google": False, "microsoft": False}, "enabled": []}


# ------------------------------------------------------- unconfigured provider


def test_unconfigured_login_is_json_503_for_xhr():
    app = oauth_app()
    resp = app.test_client().get("/api/auth/login/microsoft",
                                 headers={"X-Requested-With": "XMLHttpRequest"})
    assert resp.status_code == 503
    assert resp.get_json()["error"] == "oauth_provider_not_configured"


def test_unconfigured_login_is_json_503_for_fetch_and_plain_clients():
    app = oauth_app()
    client = app.test_client()
    assert client.get("/api/auth/login/microsoft", headers={"Sec-Fetch-Mode": "cors"}).status_code == 503
    assert client.get("/api/auth/login/microsoft").status_code == 503


def test_unconfigured_login_redirects_browser_navigation_with_error():
    app = oauth_app()
    resp = app.test_client().get(
        f"/api/auth/login/microsoft?redirect_uri={quote(CALLBACK_URL)}",
        headers={"Sec-Fetch-Mode": "navigate", "Accept": "text/html"})
    assert resp.status_code == 302
    loc = resp.headers["Location"]
    assert loc.startswith(f"{FRONTEND}/auth/oauth-callback?oauth_nonce=n0nce-%2B42&keep=1&")
    assert query_of(loc)["error"] == ["oauth_provider_not_configured"]


def test_unconfigured_login_navigation_ignores_untrusted_redirect():
    app = oauth_app()
    resp = app.test_client().get(
        "/api/auth/login/microsoft?redirect_uri=https://evil.example.com/x",
        headers={"Accept": "text/html,application/xhtml+xml"})
    assert resp.status_code == 302
    assert resp.headers["Location"].startswith(FRONTEND + "/?error=oauth_provider_not_configured")


def test_unconfigured_callback_redirects_instead_of_500():
    app = oauth_app()
    state = make_state(app)
    resp = app.test_client().get(f"/api/auth/auth/microsoft/callback?state={quote(state)}&code=x")
    assert resp.status_code == 302
    assert query_of(resp.headers["Location"])["error"] == ["oauth_provider_not_configured"]


# ----------------------------------------------------------- login redirect_uri


def _fake_google_client(monkeypatch):
    class Client:
        calls = []

        def authorize_redirect(self, redirect_uri, state, **kwargs):
            Client.calls.append(kwargs)
            return redirect(f"https://accounts.example/auth?state={quote(state)}")

    monkeypatch.setattr(oauth_clients, "create_client", lambda name: Client())
    return Client


@pytest.mark.parametrize("requested,expected", [
    (CALLBACK_URL, CALLBACK_URL),
    ("https://evil.example.com/steal", FRONTEND + "/"),
])
def test_oauth_login_redirect_uri_is_validated(monkeypatch, requested, expected):
    _fake_google_client(monkeypatch)
    app = oauth_app()
    resp = app.test_client().get(f"/api/auth/login/google?redirect_uri={quote(requested)}&promo=x")
    assert resp.status_code == 302
    state = query_of(resp.headers["Location"])["state"][0]
    with app.test_request_context():
        data = StatelessOAuthStateHandler().get_state_data(state)
    assert data["redirect_uri"] == expected
    assert data["custom_data"] == {"promo": "x"}


def test_oauth_login_without_any_allowlist_falls_back_to_post_login_url(monkeypatch):
    """0.2.x accepted any redirect_uri when AUTHSVC_ALLOWED_REDIRECT_ORIGINS was unset."""
    _fake_google_client(monkeypatch)
    app, _ = build_app(POST_LOGIN_REDIRECT_URL=FRONTEND, **GOOGLE)
    resp = app.test_client().get("/api/auth/login/google?redirect_uri=https://evil.example.com/")
    state = query_of(resp.headers["Location"])["state"][0]
    with app.test_request_context():
        assert StatelessOAuthStateHandler().get_state_data(state)["redirect_uri"] == FRONTEND


# ----------------------------------------------------------- callback failures


def test_callback_bad_state_redirects_to_default_with_error():
    app = oauth_app()
    resp = app.test_client().get("/api/auth/auth/google/callback?state=garbage&code=x")
    assert resp.status_code == 302
    assert resp.headers["Location"] == FRONTEND + "/?error=oauth_state_invalid"


def test_callback_user_cancelled_redirects_with_oauth_cancelled():
    app = oauth_app()
    state = make_state(app)
    resp = app.test_client().get(f"/api/auth/auth/google/callback?state={quote(state)}&error=access_denied")
    assert resp.status_code == 302
    loc = resp.headers["Location"]
    assert query_of(loc)["error"] == ["oauth_cancelled"]
    assert query_of(loc)["oauth_nonce"] == ["n0nce-+42"]


def test_callback_provider_exception_redirects_never_500(monkeypatch):
    def boom(*a, **kw):
        raise ConnectionError("google is down")

    monkeypatch.setattr(om.requests, "post", boom)
    app = oauth_app()
    state = make_state(app)
    resp = google_callback(app.test_client(), state)
    assert resp.status_code == 302
    assert query_of(resp.headers["Location"])["error"] == ["oauth_failed"]
    assert "access_token" not in resp.headers["Location"]


def test_callback_redirect_from_state_is_revalidated(fake_identity):
    """A state signed by an older deployment with an unvalidated redirect is not trusted."""
    app = oauth_app()
    state = make_state(app, redirect_uri="https://evil.example.com/steal")
    resp = google_callback(app.test_client(), state)
    assert urlsplit(resp.headers["Location"]).netloc == "app.example.com"


def test_deactivated_user_cannot_log_in_with_oauth(fake_identity):
    app = oauth_app()
    with app.app_context():
        User = user_model(app)
        db_of(app).session.add(User(email="oauth@example.com", provider="google", is_active=False))
        db_of(app).session.commit()
    resp = google_callback(app.test_client(), make_state(app))
    assert query_of(resp.headers["Location"])["error"] == ["oauth_account_deactivated"]


def test_on_oauth_login_hook_fires_for_returning_users_only(fake_identity):
    app = oauth_app()
    calls = []
    app.extensions["authsvc"].hooks.register("on_oauth_login", lambda u, p: calls.append((u["email"], p)))
    client = app.test_client()
    google_callback(client, make_state(app))      # first sign-in creates the account
    assert calls == []
    google_callback(client, make_state(app))      # returning user
    assert calls == [("oauth@example.com", "google")]


def test_microsoft_work_account_email_must_be_domain_verified(monkeypatch):
    app = oauth_app(MICROSOFT_CLIENT_ID="mid", MICROSOFT_CLIENT_SECRET="msecret")

    class Resp:
        status_code = 200
        text = ""

        def json(self):
            return {"id_token": "x"}

    monkeypatch.setattr(om.requests, "post", lambda *a, **kw: Resp())
    claims = {"email": "ceo@victim.com", "tid": "some-work-tenant"}
    monkeypatch.setattr(om.OAuthManager, "_verify_microsoft_id_token", lambda self, t: dict(claims))
    bp_name = next(e.split(".")[0] for e in app.view_functions if e.endswith(".microsoft_callback_authsvc"))
    mgr = om.OAuthManager(None, blueprint_name=bp_name)
    with app.test_request_context():
        with pytest.raises(om.OAuthCallbackError) as exc:
            mgr._fetch_microsoft_identity("code")
        assert exc.value.code == "oauth_email_unverified"

        claims["xms_edov"] = True
        assert mgr._fetch_microsoft_identity("code")[0] == "ceo@victim.com"

        claims.pop("xms_edov")
        claims["tid"] = "9188040d-6c67-4c5b-b112-36a304b66dad"  # personal MSA
        assert mgr._fetch_microsoft_identity("code")[0] == "ceo@victim.com"


# ------------------------------------------------------------- token transport


def _session_count(app):
    with app.app_context():
        return app.extensions["authsvc"].audit_manager.UserSession.query.count()


def test_query_transport_is_default_and_preserves_nonce(fake_identity):
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="body_only")
    loc = google_callback(app.test_client(), make_state(app)).headers["Location"]
    assert loc.startswith(f"{FRONTEND}/auth/oauth-callback?oauth_nonce=n0nce-%2B42&keep=1&access_token=")
    q = query_of(loc)
    assert q["access_token"] and q["refresh_token"]
    assert urlsplit(loc).fragment == ""


def test_fragment_transport_keeps_tokens_out_of_the_query(fake_identity):
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="body_only", AUTHSVC_OAUTH_TOKEN_TRANSPORT="fragment")
    loc = google_callback(app.test_client(), make_state(app)).headers["Location"]
    parts = urlsplit(loc)
    assert parts.query == "oauth_nonce=n0nce-%2B42&keep=1"
    assert fragment_of(loc)["access_token"] and fragment_of(loc)["refresh_token"]


def test_code_transport_never_puts_tokens_in_the_url_and_exchange_works(fake_identity):
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="dual", AUTHSVC_OAUTH_TOKEN_TRANSPORT="code")
    client = app.test_client()
    resp = google_callback(client, make_state(app))
    loc = resp.headers["Location"]
    assert "access_token" not in loc and "refresh_token" not in loc and "#" not in loc
    assert loc.startswith(f"{FRONTEND}/auth/oauth-callback?oauth_nonce=n0nce-%2B42&keep=1&oauth_code=")
    assert _session_count(app) == 0            # tokens/session are minted by the exchange

    code = query_of(loc)["oauth_code"][0]
    ex = client.post("/api/auth/oauth/exchange", json={"code": code})
    assert ex.status_code == 200, ex.get_json()
    body = ex.get_json()
    assert body["access_token"] and body["refresh_token"]
    assert _session_count(app) == 1
    with app.app_context():
        audit = app.extensions["authsvc"].audit_manager
        assert [l.action for l in audit.get_audit_logs(action="user.oauth_login")] == ["user.oauth_login"]

    # Single use.
    again = client.post("/api/auth/oauth/exchange", json={"code": code})
    assert again.status_code == 400
    assert again.get_json()["error"] == "invalid_or_expired_code"
    assert again.get_json()["code"] == "invalid_or_expired_code"


def test_code_exchange_sets_cookies_for_browsers_in_dual_mode(fake_identity):
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="dual", AUTHSVC_OAUTH_TOKEN_TRANSPORT="code")
    client = app.test_client()
    resp = google_callback(client, make_state(app), **{"User-Agent": BROWSER_UA})
    # Only the single-use browser-binding cookie is cleared; no auth cookies.
    assert all(c.startswith("authsvc_oauth_") for c in resp.headers.getlist("Set-Cookie"))
    code = query_of(resp.headers["Location"])["oauth_code"][0]
    ex = client.post("/api/auth/oauth/exchange", json={"code": code}, headers={"User-Agent": BROWSER_UA})
    cookies = " ".join(ex.headers.getlist("Set-Cookie"))
    assert "access_token_cookie=" in cookies and "refresh_token_cookie=" in cookies
    assert ex.get_json()["access_token"]


@pytest.mark.parametrize("transport", ["query", "fragment", "code"])
def test_cookies_only_browser_login_puts_nothing_in_the_url(fake_identity, transport):
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="cookies_only", AUTHSVC_OAUTH_TOKEN_TRANSPORT=transport)
    resp = google_callback(app.test_client(), make_state(app), **{"User-Agent": BROWSER_UA})
    assert resp.headers["Location"] == CALLBACK_URL
    assert "access_token_cookie=" in " ".join(resp.headers.getlist("Set-Cookie"))


@pytest.mark.parametrize("code", ["", "not-a-code", None, 42, "x" * 5000])
def test_exchange_rejects_garbage(code):
    app = oauth_app(AUTHSVC_OAUTH_TOKEN_TRANSPORT="code")
    resp = app.test_client().post("/api/auth/oauth/exchange", json={"code": code})
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "invalid_or_expired_code"
    assert resp.get_json()["code"] == "invalid_or_expired_code"
    assert resp.get_json()["message"]


def test_exchange_rejects_tampered_and_foreign_salt_codes():
    from itsdangerous import URLSafeTimedSerializer
    from conftest import SECRET
    app = oauth_app(AUTHSVC_OAUTH_TOKEN_TRANSPORT="code")
    forged = URLSafeTimedSerializer(SECRET, salt="oauth_state").dumps({"uid": 1, "jti": "a"})
    resp = app.test_client().post("/api/auth/oauth/exchange", json={"code": forged})
    assert resp.status_code == 400


def test_exchange_rejects_expired_code(fake_identity):
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="body_only", AUTHSVC_OAUTH_TOKEN_TRANSPORT="code",
                    AUTHSVC_OAUTH_CODE_TTL=1)
    client = app.test_client()
    code = query_of(google_callback(client, make_state(app)).headers["Location"])["oauth_code"][0]
    time.sleep(2.2)
    assert client.post("/api/auth/oauth/exchange", json={"code": code}).status_code == 400


def test_concurrent_exchange_of_one_code_succeeds_exactly_once(fake_identity, tmp_path):
    """Burn must be atomic across workers: uses a real file DB shared by threads."""
    app = oauth_app(SQLALCHEMY_DATABASE_URI=f"sqlite:///{tmp_path / 'race.db'}",
                    AUTHSVC_TOKEN_DELIVERY="body_only", AUTHSVC_OAUTH_TOKEN_TRANSPORT="code")
    code = query_of(google_callback(app.test_client(), make_state(app)).headers["Location"])["oauth_code"][0]

    results = []
    barrier = threading.Barrier(4)

    def worker():
        client = app.test_client()
        barrier.wait()
        results.append(client.post("/api/auth/oauth/exchange", json={"code": code}).status_code)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results).count(200) == 1, results


def test_code_exchange_for_banned_user_is_refused(fake_identity):
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="body_only", AUTHSVC_OAUTH_TOKEN_TRANSPORT="code")
    client = app.test_client()
    code = query_of(google_callback(client, make_state(app)).headers["Location"])["oauth_code"][0]
    with app.app_context():
        u = user_model(app).query.filter_by(email="oauth@example.com").first()
        u.is_active = False
        db_of(app).session.commit()
    assert client.post("/api/auth/oauth/exchange", json={"code": code}).status_code == 403


def test_token_generation_failure_error_redirect_handles_existing_query(fake_identity, monkeypatch):
    from flask_headless_auth.managers.token_manager import TokenManager

    def fail(self, *a, **kw):
        raise RuntimeError("db down")

    monkeypatch.setattr(TokenManager, "generate_token_authsvc", fail)
    app = oauth_app(AUTHSVC_TOKEN_DELIVERY="body_only")
    loc = google_callback(app.test_client(), make_state(app)).headers["Location"]
    # 0.3.0: renamed from token_generation_failed to share the oauth_ prefix.
    assert loc == CALLBACK_URL + "&error=oauth_token_generation_failed"


def test_invalid_transport_fails_fast_at_init():
    with pytest.raises(ValueError):
        build_app(AUTHSVC_OAUTH_TOKEN_TRANSPORT="cookie")


def test_query_transport_logs_one_time_deprecation(caplog, monkeypatch):
    import flask_headless_auth.core as core
    monkeypatch.setattr(core, "_warned_query_transport", False)
    with caplog.at_level(logging.WARNING, logger="flask_headless_auth.core"):
        build_app()
        build_app()
    assert caplog.text.count("AUTHSVC_OAUTH_TOKEN_TRANSPORT='query' is deprecated") == 1
