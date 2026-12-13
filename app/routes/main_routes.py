"""Public pages and Security Center interactive demonstration routes."""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from app.security.hashing import (
    hash_password,
    inspect_scrypt_hash,
    is_scrypt_hash,
    verify_password,
)

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def index():
    """Render the landing page."""
    return render_template("index.html")


@main_bp.route("/security-center")
def security_center():
    """Render the Security Center educational guide and hashing playground."""
    sample_password = "Demo!Pass#2026"
    sample_hash_a = hash_password(sample_password)
    sample_hash_b = hash_password(sample_password)
    return render_template(
        "security_center.html",
        sample_password=sample_password,
        sample_hash_a=sample_hash_a,
        sample_hash_b=sample_hash_b,
        sample_anatomy_a=inspect_scrypt_hash(sample_hash_a),
        sample_anatomy_b=inspect_scrypt_hash(sample_hash_b),
    )


@main_bp.route("/security-center/demo-hash", methods=["POST"])
def demo_hash():
    """Demonstrate Scrypt hashing and verification using dummy inputs only.

    Never persists, logs, or queries any user credentials.
    """
    payload = request.get_json(silent=True) or {}
    action = (payload.get("action") or "").strip().lower()
    demo_password = payload.get("demo_password") or ""

    if not isinstance(demo_password, str) or not demo_password or len(demo_password) > 64:
        return (
            jsonify(
                {
                    "ok": False,
                    "error": "Enter a dummy demonstration password between 1 and 64 characters.",
                }
            ),
            400,
        )

    if action == "hash":
        primary_hash = hash_password(demo_password)
        secondary_hash = hash_password(demo_password)
        return jsonify(
            {
                "ok": True,
                "action": "hash",
                "primary_hash": primary_hash,
                "primary_anatomy": inspect_scrypt_hash(primary_hash),
                "secondary_hash": secondary_hash,
                "secondary_anatomy": inspect_scrypt_hash(secondary_hash),
            }
        )

    if action == "verify":
        demo_hash_value = payload.get("demo_hash") or ""
        if not isinstance(demo_hash_value, str) or not is_scrypt_hash(demo_hash_value):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "Provide a valid Scrypt hash generated in the demonstration box above.",
                    }
                ),
                400,
            )
        matched = verify_password(demo_hash_value, demo_password)
        return jsonify(
            {
                "ok": True,
                "action": "verify",
                "matched": matched,
            }
        )

    return jsonify({"ok": False, "error": "Unsupported demonstration action."}), 400


@main_bp.route("/about")
def about():
    """Render the About Project page."""
    return render_template("about.html")
