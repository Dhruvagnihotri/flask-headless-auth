"""Shared helpers for the 0.3.0 regression tests."""

from urllib.parse import urlsplit, parse_qs

import pytest
from flask import Flask

from flask_headless_auth import AuthSvc

SECRET = "test-secret-key-that-is-long-enough-for-hs256"
BROWSER_UA = "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/120 Safari/537.36"


def build_app(authsvc_kwargs=None, **config):
    app = Flask(__name__)
    app.config.update(
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
        JWT_SECRET_KEY=SECRET,
        SECRET_KEY=SECRET,
        JWT_COOKIE_SECURE=False,
        RATELIMIT_ENABLED=False,
        TESTING=True,
    )
    app.config.update(config)
    auth = AuthSvc(app, **(authsvc_kwargs or {}))
    return app, auth


@pytest.fixture
def make_app():
    return build_app


def signup(client, email="user@example.com", password="correct-horse-battery-1", **extra):
    body = {"email": email, "password": password, **extra}
    return client.post("/api/auth/register", json=body)


def login(client, email="user@example.com", password="correct-horse-battery-1", **kw):
    return client.post("/api/auth/login", json={"email": email, "password": password}, **kw)


def query_of(url):
    return parse_qs(urlsplit(url).query, keep_blank_values=True)


def fragment_of(url):
    return parse_qs(urlsplit(url).fragment, keep_blank_values=True)


def user_model(app):
    return app.extensions["authsvc"].user_model


def db_of(app):
    return app.extensions["authsvc"].db
