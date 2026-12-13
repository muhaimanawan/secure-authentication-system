"""HTTP security response headers and cache-control helpers."""

from __future__ import annotations

from flask import Flask, Response, request


def register_security_headers(app: Flask) -> None:
    """Attach security headers to all HTTP responses."""

    @app.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=(), payment=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            (
                "default-src 'self'; "
                "script-src 'self' https://unpkg.com https://cdn.jsdelivr.net; "
                "style-src 'self' https://fonts.googleapis.com; "
                "font-src 'self' https://fonts.gstatic.com; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'"
            ),
        )

        # Prevent caching of authenticated pages and authentication endpoints.
        if request.endpoint in {
            "auth.login",
            "auth.register",
            "auth.forgot_password",
            "auth.reset_password",
            "dashboard.index",
            "dashboard.change_password",
        }:
            response.headers["Cache-Control"] = (
                "no-store, no-cache, must-revalidate, private, max-age=0"
            )
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"

        # Only advertise HSTS when served over HTTPS in production.
        if request.is_secure or (
            not app.debug and not app.testing and app.config.get("SESSION_COOKIE_SECURE")
        ):
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )

        return response
