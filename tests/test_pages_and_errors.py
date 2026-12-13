"""Tests for public pages, Security Center demo endpoint, responsiveness metadata, and error pages."""

from __future__ import annotations

from tests.conftest import extract_csrf_token


def test_all_public_pages_render_with_responsive_meta(client):
    routes = ["/", "/register", "/login", "/forgot-password", "/security-center", "/about"]
    for route in routes:
        resp = client.get(route)
        assert resp.status_code == 200, f"Expected 200 for {route}"
        assert b'name="viewport"' in resp.data


def test_security_center_demo_hash_and_verify_endpoint(client):
    page = client.get("/security-center")
    csrf_token = extract_csrf_token(page.data)

    hash_resp = client.post(
        "/security-center/demo-hash",
        headers={"X-CSRFToken": csrf_token},
        json={"action": "hash", "demo_password": "CourseDemo!2026"},
    )
    assert hash_resp.status_code == 200
    payload = hash_resp.get_json()
    assert payload["ok"] is True
    assert payload["primary_hash"].startswith("scrypt:")
    assert payload["secondary_hash"].startswith("scrypt:")
    assert payload["primary_hash"] != payload["secondary_hash"]

    verify_match = client.post(
        "/security-center/demo-hash",
        headers={"X-CSRFToken": csrf_token},
        json={
            "action": "verify",
            "demo_password": "CourseDemo!2026",
            "demo_hash": payload["primary_hash"],
        },
    )
    assert verify_match.status_code == 200
    assert verify_match.get_json()["matched"] is True

    verify_mismatch = client.post(
        "/security-center/demo-hash",
        headers={"X-CSRFToken": csrf_token},
        json={
            "action": "verify",
            "demo_password": "WrongDemoPassword",
            "demo_hash": payload["primary_hash"],
        },
    )
    assert verify_mismatch.status_code == 200
    assert verify_mismatch.get_json()["matched"] is False


def test_404_error_page_renders_safely(client):
    resp = client.get("/this-page-does-not-exist")
    assert resp.status_code == 404
    assert b"404" in resp.data
    assert b"Resource Not Found" in resp.data


def test_500_error_page_hides_internals(app):
    @app.route("/__trigger_test_500")
    def _boom():
        raise RuntimeError("sensitive internal trace marker")

    app.config["PROPAGATE_EXCEPTIONS"] = False
    test_client = app.test_client()
    resp = test_client.get("/__trigger_test_500")
    assert resp.status_code == 500
    assert b"500" in resp.data
    assert b"sensitive internal trace marker" not in resp.data
