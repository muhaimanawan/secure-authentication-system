"""Tests for user registration, validation, and duplicate prevention."""

from __future__ import annotations

from app.models.user_model import get_user_by_email
from tests.conftest import register_user


def test_valid_registration_creates_hashed_user(app, client):
    resp = register_user(client)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]

    with app.app_context():
        user = get_user_by_email("ayesha@university.edu")
        assert user is not None
        assert user["username"] == "ayesha_sec"
        assert user["full_name"] == "Ayesha Khan"
        assert user["password_hash"].startswith("scrypt:")
        assert user["password_hash"] != "Str0ng!Pass#2026"


def test_duplicate_email_registration_is_rejected(client):
    first = register_user(client)
    assert first.status_code == 302

    dup = register_user(
        client,
        username="different_user",
        email="AYESHA@university.edu",
    )
    assert dup.status_code == 400
    assert b"already exists" in dup.data


def test_duplicate_username_registration_is_rejected(client):
    first = register_user(client)
    assert first.status_code == 302

    dup = register_user(
        client,
        username="Ayesha_Sec",
        email="other@university.edu",
    )
    assert dup.status_code == 400
    assert b"already taken" in dup.data


def test_invalid_email_format_rejected(client):
    resp = register_user(client, email="not-an-email")
    assert resp.status_code == 400
    assert b"valid email address" in resp.data


def test_weak_password_rejected(client):
    resp = register_user(
        client,
        password="password123",
        confirm_password="password123",
    )
    assert resp.status_code == 400
    assert b"uppercase" in resp.data.lower() or b"special" in resp.data.lower()


def test_password_mismatch_rejected(client):
    resp = register_user(
        client,
        password="Str0ng!Pass#2026",
        confirm_password="Diff3rent!Pass#2026",
    )
    assert resp.status_code == 400
    assert b"Passwords do not match" in resp.data


def test_terms_checkbox_required(client):
    resp = register_user(client, terms_accepted=False)
    assert resp.status_code == 400
    assert b"accept the terms" in resp.data.lower()
