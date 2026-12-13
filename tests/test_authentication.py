"""Tests for login, generic errors, logout, session regeneration, and expiration."""

from __future__ import annotations

import time

from tests.conftest import extract_csrf_token, login_user, register_user


def test_valid_login_and_dashboard_access(client):
    register_user(client)
    login_resp = login_user(client)
    assert login_resp.status_code == 302
    assert "/dashboard" in login_resp.headers["Location"]

    dash = client.get("/dashboard/")
    assert dash.status_code == 200
    assert b"Welcome, Ayesha Khan" in dash.data
    assert b"Scrypt + Salt" in dash.data


def test_invalid_email_and_wrong_password_return_identical_generic_error(client):
    register_user(client)

    wrong_email = login_user(client, email="nobody@university.edu", password="Str0ng!Pass#2026")
    wrong_pass = login_user(client, email="ayesha@university.edu", password="Wrong!Password#1")

    assert wrong_email.status_code == 401
    assert wrong_pass.status_code == 401
    assert b"Invalid email or password." in wrong_email.data
    assert b"Invalid email or password." in wrong_pass.data


def test_session_regeneration_on_login(client):
    register_user(client)

    with client.session_transaction() as sess:
        sess["pre_login_marker"] = "attacker_fixed_value"

    login_resp = login_user(client)
    assert login_resp.status_code == 302

    with client.session_transaction() as sess:
        assert "pre_login_marker" not in sess
        assert "session_nonce" in sess
        assert sess.get("user_id") is not None


def test_protected_dashboard_blocks_unauthenticated_access(client):
    resp = client.get("/dashboard/", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_logout_clears_session_and_revokes_dashboard(client):
    register_user(client)
    login_user(client)

    dash = client.get("/dashboard/")
    assert dash.status_code == 200
    csrf_token = extract_csrf_token(dash.data)

    logout_resp = client.post(
        "/logout",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert logout_resp.status_code == 302
    assert "/login" in logout_resp.headers["Location"]

    after_logout = client.get("/dashboard/", follow_redirects=False)
    assert after_logout.status_code == 302
    assert "/login" in after_logout.headers["Location"]


def test_session_idle_expiration_blocks_dashboard(app, client):
    register_user(client)
    login_user(client)

    with client.session_transaction() as sess:
        # Backdate last_active_at beyond the 30-minute idle limit.
        sess["last_active_at"] = int(time.time()) - (31 * 60)

    resp = client.get("/dashboard/", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_session_absolute_expiration_blocks_dashboard(app, client):
    register_user(client)
    login_user(client)

    with client.session_transaction() as sess:
        sess["authenticated_at"] = int(time.time()) - (481 * 60)

    resp = client.get("/dashboard/", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_remember_me_sets_permanent_session(client):
    register_user(client)
    resp = login_user(client, remember_me=True)
    assert resp.status_code == 302

    with client.session_transaction() as sess:
        assert sess.get("remember_me") is True
        assert sess.permanent is True


def test_dashboard_change_password_rotates_scrypt_hash(app, client):
    register_user(client)
    login_user(client)

    dash = client.get("/dashboard/")
    csrf_token = extract_csrf_token(dash.data)

    # Wrong current password should fail
    bad_resp = client.post(
        "/dashboard/change-password",
        data={
            "csrf_token": csrf_token,
            "current_password": "Wrong!Current#1",
            "new_password": "Updated!Pass#2026",
            "confirm_new_password": "Updated!Pass#2026",
        },
        follow_redirects=True,
    )
    assert bad_resp.status_code == 200
    assert b"Current password verification failed." in bad_resp.data

    # Correct current password should rotate hash and preserve authenticated dashboard
    dash_again = client.get("/dashboard/")
    csrf_token2 = extract_csrf_token(dash_again.data)
    ok_resp = client.post(
        "/dashboard/change-password",
        data={
            "csrf_token": csrf_token2,
            "current_password": "Str0ng!Pass#2026",
            "new_password": "Updated!Pass#2026",
            "confirm_new_password": "Updated!Pass#2026",
        },
        follow_redirects=True,
    )
    assert ok_resp.status_code == 200
    assert b"Password updated and re-hashed with a fresh Scrypt salt." in ok_resp.data

