"""Open-redirect (CWE-601) regression tests: one allowlist for every redirect."""

import logging

import pytest

from conftest import build_app, signup
from flask_headless_auth.utils.redirect import (
    validate_redirect_url, get_allowed_redirect_origins, append_query_params,
)


@pytest.fixture
def app():
    app, _ = build_app(
        AUTHSVC_ALLOWED_REDIRECT_URLS=["https://mail.example.com/"],
        AUTHSVC_ALLOWED_REDIRECT_ORIGINS=["https://oauth.example.com"],
        POST_LOGIN_REDIRECT_URL="https://app.example.com/dashboard",
    )
    return app


def test_both_allowlist_keys_and_post_login_origin_are_honoured(app):
    with app.test_request_context():
        assert get_allowed_redirect_origins() == {
            "https://mail.example.com", "https://oauth.example.com", "https://app.example.com",
        }
        for url in ("https://mail.example.com/reset?x=1",
                    "https://oauth.example.com/cb?oauth_nonce=abc",
                    "https://app.example.com/anything"):
            assert validate_redirect_url(url) == url


@pytest.mark.parametrize("url", [
    "https://evil.example.com/steal",
    "https://app.example.com.evil.com/",        # what a startswith() check lets through
    "https://app.example.com@evil.com/",         # userinfo
    "https://evil.com\\@app.example.com/",       # backslash parsing differential
    "javascript:alert(1)",
    "/relative/path",
    "//evil.com/",
    "https://app.example.com /x",
    "",
    None,
    123,
])
def test_hostile_or_malformed_urls_are_rejected(app, url):
    with app.test_request_context():
        assert validate_redirect_url(url) is None


def test_rejection_log_does_not_contain_the_full_url(app, caplog):
    secret_query = "https://evil.example.com/x?token=super-secret-value"
    with app.test_request_context(), caplog.at_level(logging.WARNING):
        assert validate_redirect_url(secret_query) is None
    assert "super-secret-value" not in caplog.text
    assert "evil.example.com" in caplog.text


def test_wildcard_entry_is_not_a_wildcard():
    app, _ = build_app(AUTHSVC_ALLOWED_REDIRECT_ORIGINS=["*"], POST_LOGIN_REDIRECT_URL=None)
    with app.test_request_context():
        assert validate_redirect_url("https://evil.example.com/") is None


def test_append_query_params_preserves_existing_query_verbatim():
    url = "https://app.example.com/cb?oauth_nonce=a%2Bb&flag=&x=1#frag"
    out = append_query_params(url, {"error": "oauth_failed"}, drop_keys=("access_token",))
    assert out == "https://app.example.com/cb?oauth_nonce=a%2Bb&flag=&x=1&error=oauth_failed#frag"
    # And a URL without any query gets exactly one '?'.
    assert append_query_params("https://a.com/p", {"error": "e"}) == "https://a.com/p?error=e"


# ---------------------------------------------------------------- password reset


def _capture_reset_hook(app):
    calls = []
    app.extensions["authsvc"].hooks.register(
        "send_password_reset_email", lambda user, token, redirect_url: calls.append(redirect_url))
    return calls


@pytest.mark.parametrize("redirect_url,expected", [
    ("https://evil.example.com/reset", None),
    ("https://app.example.com.evil.com/reset", None),
    ("https://mail.example.com/reset-password", "https://mail.example.com/reset-password"),
    ("https://oauth.example.com/reset", "https://oauth.example.com/reset"),
    ("https://app.example.com/reset", "https://app.example.com/reset"),
    (None, None),
])
def test_password_reset_redirect_is_validated_before_the_hook(app, redirect_url, expected):
    calls = _capture_reset_hook(app)
    client = app.test_client()
    signup(client)
    resp = client.post("/api/auth/request-password-reset",
                       json={"email": "user@example.com", "redirect_url": redirect_url})
    assert resp.status_code == 200
    assert calls == [expected]


def test_password_reset_with_empty_body_is_not_a_500(app):
    resp = app.test_client().post("/api/auth/request-password-reset", data="nope",
                                  content_type="text/plain")
    assert resp.status_code == 200
