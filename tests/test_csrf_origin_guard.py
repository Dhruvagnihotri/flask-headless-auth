"""Cross-site cookie-authenticated writes are rejected (form-POST CSRF).

A plain HTML form POST from another site skips CORS preflight and carries
the JWT cookies under SameSite=None. Body-less endpoints (/logout, a payments
/cancel, app routes) would act on it.
"""

from flask import jsonify

from conftest import BROWSER_UA, build_app, login, signup

FRONTEND = "https://app.example.com"


def _app(**config):
    config.setdefault("FRONTEND_URL", FRONTEND)
    config.setdefault("AUTHSVC_TOKEN_DELIVERY", "cookies_only")
    app, _ = build_app(**config)
    calls = []

    @app.route("/api/app/danger", methods=["POST"])
    def danger():
        calls.append(1)
        return jsonify(ok=True)

    return app, calls


def _signed_in(app):
    client = app.test_client()
    client.environ_base["HTTP_USER_AGENT"] = BROWSER_UA
    assert signup(client).status_code in (200, 201)
    assert login(client).status_code == 200
    assert client.get_cookie("access_token_cookie") is not None
    return client


def test_cross_site_form_post_with_cookie_is_rejected():
    app, calls = _app()
    client = _signed_in(app)
    resp = client.post("/api/app/danger", data={"x": "1"},
                       headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403
    body = resp.get_json()
    assert body["code"] == "csrf_origin_rejected" and body["error"]
    assert calls == []


def test_null_origin_is_rejected():
    app, calls = _app()
    client = _signed_in(app)
    assert client.post("/api/app/danger", headers={"Origin": "null"}).status_code == 403
    assert calls == []


def test_referer_is_used_when_origin_is_missing():
    app, calls = _app()
    client = _signed_in(app)
    resp = client.post("/api/app/danger", headers={"Referer": "https://evil.example/page"})
    assert resp.status_code == 403
    ok = client.post("/api/app/danger", headers={"Referer": FRONTEND + "/billing"})
    assert ok.status_code == 200 and calls == [1]


def test_allowed_frontend_same_host_and_trusted_origins_pass():
    app, calls = _app(AUTHSVC_CSRF_TRUSTED_ORIGINS=["https://admin.example.com"])
    client = _signed_in(app)
    assert client.post("/api/app/danger", headers={"Origin": FRONTEND}).status_code == 200
    assert client.post("/api/app/danger", headers={"Origin": "http://localhost"}).status_code == 200
    assert client.post("/api/app/danger", headers={"Origin": "https://admin.example.com"}).status_code == 200
    assert len(calls) == 3


def test_requests_without_cookie_bearer_or_origin_are_not_affected():
    app, calls = _app()
    anon = app.test_client()
    # No JWT cookie: nothing to forge.
    assert anon.post("/api/app/danger", headers={"Origin": "https://evil.example"}).status_code == 200
    client = _signed_in(app)
    # Bearer header: a form cannot set it.
    assert client.post("/api/app/danger", headers={
        "Origin": "https://evil.example", "Authorization": "Bearer x"}).status_code == 200
    # No Origin or Referer: a non-browser client.
    assert client.post("/api/app/danger").status_code == 200
    # Safe methods are never checked.
    assert client.get("/api/auth/check-auth", headers={"Origin": "https://evil.example"}).status_code != 403
    assert len(calls) == 3


def test_cross_site_logout_does_not_end_the_session():
    app, _ = _app()
    client = _signed_in(app)
    resp = client.post("/api/auth/logout", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403
    assert client.get("/api/auth/user/@me").status_code == 200


def test_guard_can_be_disabled_or_path_exempted():
    app, calls = _app(AUTHSVC_CSRF_ORIGIN_CHECK=False)
    client = _signed_in(app)
    assert client.post("/api/app/danger", headers={"Origin": "https://evil.example"}).status_code == 200

    app2, calls2 = _app(AUTHSVC_CSRF_EXEMPT_PATHS=["/api/app/"])
    client2 = _signed_in(app2)
    assert client2.post("/api/app/danger", headers={"Origin": "https://evil.example"}).status_code == 200
    assert calls == [1] and calls2 == [1]


def test_csrf_case_insensitive_trusted_same_host_scheme_and_exempt_boundary():
    app, calls = _app(
        AUTHSVC_CSRF_TRUSTED_ORIGINS=["HTTPS://Admin.Example.com"],
        AUTHSVC_CSRF_EXEMPT_PATHS=["/api/hook"],
    )

    @app.route("/api/hook", methods=["POST"])
    def hook():
        calls.append("hook")
        return jsonify(ok=True)

    @app.route("/api/hook-admin", methods=["POST"])
    def hook_admin():
        calls.append("hook-admin")
        return jsonify(ok=True)

    client = _signed_in(app)
    assert client.post("/api/app/danger", headers={"Origin": "https://admin.example.com"}).status_code == 200
    assert client.post("/api/app/danger", base_url="https://localhost",
                       headers={"Origin": "http://localhost"}).status_code == 403
    assert client.post("/api/hook", headers={"Origin": "https://mail.example.com"}).status_code == 200
    assert client.post("/api/hook-admin", headers={"Origin": "https://evil.example"}).status_code == 403
    assert calls == [1, "hook"]
