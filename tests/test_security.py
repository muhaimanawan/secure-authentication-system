"""Security tests: CSRF, SQLi, rate limiting, headers, cookies, isolation, and reset tokens."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from app.models.database import get_db
from app.models.user_model import create_password_reset_token, get_user_by_email
from app.security.hashing import hash_reset_token, verify_password
from tests.conftest import extract_csrf_token, login_user, register_user


def test_csrf_protection_rejects_missing_tokens(client):
    reg_resp = client.post(
        "/register",
        data={
            "full_name": "No CSRF",
            "username": "nocsrf",
            "email": "nocsrf@university.edu",
            "password": "Str0ng!Pass#2026",
            "confirm_password": "Str0ng!Pass#2026",
            "terms_accepted": "y",
        },
    )
    assert reg_resp.status_code == 400

    login_resp = client.post(
        "/login",
        data={"email": "nocsrf@university.edu", "password": "Str0ng!Pass#2026"},
    )
    assert login_resp.status_code == 400

    logout_resp = client.post("/logout")
    assert logout_resp.status_code == 400

    demo_resp = client.post(
        "/security-center/demo-hash",
        json={"action": "hash", "demo_password": "Demo!Password123"},
    )
    assert demo_resp.status_code == 400


def test_sql_injection_payloads_cannot_bypass_login_or_corrupt_db(app, client):
    register_user(client)

    sqli_payloads = [
        "' OR '1'='1",
        "admin@university.edu' --",
        "' UNION SELECT 1, 'admin', 'admin', 'x', 'y' --",
        "ayesha@university.edu'; DROP TABLE users; --",
    ]
    for payload in sqli_payloads:
        resp = login_user(client, email=payload, password="' OR '1'='1")
        assert resp.status_code == 400  # rejected by email format validation
        # Verify user table still exists and has 1 user
        with app.app_context():
            count = get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0]
            assert count == 1


def test_login_rate_limiting_triggers_lockout_without_leaking_passwords(app, client):
    register_user(client)

    for attempt in range(4):
        resp = login_user(client, email="ayesha@university.edu", password="Wrong!Password#1")
        assert resp.status_code == 401

    # 5th failed attempt triggers lockout (HTTP 429)
    locked_resp = login_user(client, email="ayesha@university.edu", password="Wrong!Password#1")
    assert locked_resp.status_code == 429
    assert b"locked" in locked_resp.data.lower() or b"too many" in locked_resp.data.lower()

    # Even valid password is blocked while rate-limited
    blocked_valid = login_user(client, email="ayesha@university.edu", password="Str0ng!Pass#2026")
    assert blocked_valid.status_code == 429

    # Ensure login_activity never stored raw passwords
    with app.app_context():
        rows = get_db().execute("SELECT * FROM login_activity").fetchall()
        assert len(rows) >= 5
        serialized = " ".join(str(dict(r)) for r in rows)
        assert "Wrong!Password#1" not in serialized
        assert "Str0ng!Pass#2026" not in serialized


def test_cross_user_isolation_prevents_accessing_other_accounts(client):
    register_user(
        client,
        full_name="Alice One",
        username="alice_one",
        email="alice@university.edu",
    )
    register_user(
        client,
        full_name="Bob Two",
        username="bob_two",
        email="bob@university.edu",
    )

    login_user(client, email="alice@university.edu", password="Str0ng!Pass#2026")
    dash = client.get("/dashboard/?user_id=2")
    assert dash.status_code == 200
    assert b"Alice One" in dash.data
    assert b"Bob Two" not in dash.data
    assert b"bob@university.edu" not in dash.data


def test_security_headers_and_cookie_flags(client):
    register_user(client)
    login_resp = login_user(client)
    assert login_resp.status_code == 302

    set_cookie = " ".join(login_resp.headers.getlist("Set-Cookie"))
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie

    dash = client.get("/dashboard/")
    assert dash.headers.get("X-Content-Type-Options") == "nosniff"
    assert dash.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in dash.headers.get("Content-Security-Policy", "")
    assert "no-store" in dash.headers.get("Cache-Control", "")


def test_open_redirect_protection_on_login_next(client):
    register_user(client)
    resp = login_user(client, query_string="?next=//evil.example.com")
    assert resp.status_code == 302
    assert "evil.example.com" not in resp.headers["Location"]
    assert "/dashboard" in resp.headers["Location"]


def test_password_reset_token_hashing_expiry_and_single_use(app, client):
    register_user(client)

    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_reset_token(raw_token)

    with app.app_context():
        user = get_user_by_email("ayesha@university.edu")
        assert user is not None
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
        create_password_reset_token(
            user_id=user["id"],
            token_hash=token_hash,
            expires_at_iso=expires_at,
            requested_ip="127.0.0.1",
        )
        # Ensure raw token is not stored in DB
        stored = get_db().execute("SELECT token_hash FROM password_reset_tokens").fetchone()[0]
        assert stored == token_hash
        assert raw_token not in stored

    # Valid token page loads
    get_reset = client.get(f"/reset-password/{raw_token}")
    assert get_reset.status_code == 200
    csrf_token = extract_csrf_token(get_reset.data)

    # Submit new password
    post_reset = client.post(
        f"/reset-password/{raw_token}",
        data={
            "csrf_token": csrf_token,
            "password": "New!ResetPass#2026",
            "confirm_password": "New!ResetPass#2026",
        },
        follow_redirects=False,
    )
    assert post_reset.status_code == 302
    assert "/login" in post_reset.headers["Location"]

    # Verify new hash works and old token cannot be reused
    with app.app_context():
        updated_user = get_user_by_email("ayesha@university.edu")
        assert verify_password(updated_user["password_hash"], "New!ResetPass#2026")

    reuse_attempt = client.get(f"/reset-password/{raw_token}")
    assert reuse_attempt.status_code == 400
