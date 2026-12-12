"""Regression tests for defects found in the final 0.3.0 review pass."""

from flask_headless_auth import extensions

from conftest import build_app, signup, user_model


# ------------------------------------------- RATELIMIT_DEFAULT given as a list


def test_list_ratelimit_default_is_honoured_not_a_crash(monkeypatch):
    # PDFCourt sets RATELIMIT_DEFAULT as a Python list. 0.2.x never read the
    # key; 0.3.0 does, and Flask-Limiter only parses a single string, so the
    # list made every request raise (or silently lose its limits when
    # RATELIMIT_SWALLOW_ERRORS is on).
    monkeypatch.setattr(extensions, "_limiter", None)
    app, _ = build_app(RATELIMIT_ENABLED=True,
                       RATELIMIT_DEFAULT=["2 per minute", "20000 per hour"])

    @app.route("/ping")
    def ping():
        return "ok"

    client = app.test_client()
    codes = [client.get("/ping").status_code for _ in range(3)]
    assert codes == [200, 200, 429]
    assert app.config["RATELIMIT_DEFAULT"] == "2 per minute; 20000 per hour"


# --------------------------- before_signup returning a copy of the request body


def test_before_signup_returning_body_copy_does_not_readmit_client_role():
    app, auth = build_app()

    @auth.hook("before_signup")
    def enrich(data):
        copy = dict(data)
        copy["first_name"] = "FromHook"
        return copy

    resp = signup(app.test_client(), email="copy@example.com", role_id=1, is_active=False)
    assert resp.status_code == 201
    with app.app_context():
        user = user_model(app).query.filter_by(email="copy@example.com").first()
        assert user.role_id is None          # client-chosen role dropped
        assert user.is_active is True        # client-chosen flag dropped
        assert user.first_name == "FromHook"  # the hook's own decision kept


def test_before_signup_returned_value_that_differs_is_still_kept():
    app, auth = build_app()

    @auth.hook("before_signup")
    def assign_role(data):
        return {**data, "role_id": 7}

    signup(app.test_client(), email="role@example.com", role_id=1)
    with app.app_context():
        assert user_model(app).query.filter_by(email="role@example.com").first().role_id == 7


# ------------------------------------------------ stable codes for common errors


def test_common_register_and_login_errors_have_specific_codes():
    app, _ = build_app()
    client = app.test_client()
    signup(client, email="dup@example.com")

    dup = signup(client, email="dup@example.com").get_json()
    assert dup["error"] == "Email is already registered"
    assert dup["code"] == "email_already_registered"

    bad = signup(client, email="not-an-email").get_json()
    assert bad["error"] == "Invalid email format" and bad["code"] == "invalid_email_format"
