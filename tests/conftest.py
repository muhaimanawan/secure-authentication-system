"""Pytest fixtures providing an isolated Flask app and SQLite database per test."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict

import pytest

from app import create_app


def extract_csrf_token(html_bytes: bytes) -> str:
    """Extract the Flask-WTF CSRF token from rendered HTML meta or hidden input."""
    html = html_bytes.decode("utf-8", errors="ignore")
    meta_match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    if meta_match:
        return meta_match.group(1)
    input_match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    if input_match:
        return input_match.group(1)
    raise AssertionError("CSRF token not found in HTML response.")


@pytest.fixture()
def app(tmp_path: Path):
    """Create an isolated test application backed by a temporary SQLite database."""
    db_file = tmp_path / "test_auth.db"
    test_app = create_app(
        config_name="testing",
        config_overrides={
            "DATABASE_PATH": str(db_file),
            "LOGIN_MAX_ATTEMPTS": 5,
            "LOGIN_WINDOW_MINUTES": 15,
            "LOGIN_LOCKOUT_MINUTES": 15,
            "SESSION_IDLE_TIMEOUT_MINUTES": 30,
            "SESSION_ABSOLUTE_LIFETIME_MINUTES": 480,
        },
    )
    yield test_app


@pytest.fixture()
def client(app):
    """Return a Flask test client."""
    return app.test_client()


@pytest.fixture()
def csrf_helper():
    """Return helper function to pull CSRF tokens from responses."""
    return extract_csrf_token


def register_user(
    client,
    *,
    full_name: str = "Ayesha Khan",
    username: str = "ayesha_sec",
    email: str = "ayesha@university.edu",
    password: str = "Str0ng!Pass#2026",
    confirm_password: str | None = None,
    terms_accepted: bool = True,
):
    """Helper to fetch registration page CSRF token and submit registration."""
    get_resp = client.get("/register")
    token = extract_csrf_token(get_resp.data)
    payload: Dict[str, str] = {
        "csrf_token": token,
        "full_name": full_name,
        "username": username,
        "email": email,
        "password": password,
        "confirm_password": confirm_password if confirm_password is not None else password,
    }
    if terms_accepted:
        payload["terms_accepted"] = "y"
    return client.post("/register", data=payload, follow_redirects=False)


def login_user(
    client,
    *,
    email: str = "ayesha@university.edu",
    password: str = "Str0ng!Pass#2026",
    remember_me: bool = False,
    query_string: str = "",
):
    """Helper to fetch login page CSRF token and submit login."""
    url = f"/login{query_string}"
    get_resp = client.get(url)
    token = extract_csrf_token(get_resp.data)
    payload = {
        "csrf_token": token,
        "email": email,
        "password": password,
    }
    if remember_me:
        payload["remember_me"] = "y"
    return client.post(url, data=payload, follow_redirects=False)
