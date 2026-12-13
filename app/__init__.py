"""Flask application factory, extensions, error handlers, and lifecycle hooks."""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, Type

from flask import Flask, g, jsonify, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect

from app.config import CONFIG_MAP, BaseConfig
from app.forms.auth_forms import LogoutForm
from app.models.database import register_db_lifecycle
from app.routes.auth_routes import auth_bp
from app.routes.dashboard_routes import dashboard_bp
from app.routes.main_routes import main_bp
from app.security.headers import register_security_headers
from app.security.session_manager import get_current_authenticated_user

csrf = CSRFProtect()


def _configure_logging(app: Flask) -> None:
    """Configure minimal safe logging without sensitive credentials."""
    log_level = logging.INFO if app.debug else logging.WARNING
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    # Suppress verbose Werkzeug reloader noise only if needed; never log request bodies.
    app.logger.setLevel(log_level)


def create_app(
    config_name: str | None = None,
    config_overrides: Dict[str, Any] | None = None,
) -> Flask:
    """Create and configure the Flask application instance."""
    app = Flask(__name__, instance_relative_config=True)

    env_name = (config_name or os.environ.get("FLASK_ENV") or "development").lower()
    config_cls: Type[BaseConfig] = CONFIG_MAP.get(env_name, CONFIG_MAP["development"])
    app.config.from_object(config_cls() if env_name == "production" else config_cls)

    if config_overrides:
        app.config.update(config_overrides)

    _configure_logging(app)
    csrf.init_app(app)
    register_db_lifecycle(app)
    register_security_headers(app)

    @app.before_request
    def load_authenticated_user() -> None:
        g.current_user = get_current_authenticated_user()

    @app.context_processor
    def inject_global_template_context() -> Dict[str, Any]:
        return {
            "current_user": getattr(g, "current_user", None),
            "logout_form": LogoutForm(),
            "app_name": app.config.get("APP_NAME", "AegisAuth"),
        }

    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)

    _register_error_handlers(app)
    return app


def _register_error_handlers(app: Flask) -> None:
    """Register safe, informative error handlers without exposing internals."""

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error: CSRFError):
        if request.is_json or request.path.startswith("/security-center/demo-hash"):
            return (
                jsonify(
                    {
                        "ok": False,
                        "error": "Security token validation failed. Please refresh and try again.",
                    }
                ),
                400,
            )
        return (
            render_template(
                "errors/404.html",
                error_code=400,
                error_title="Security Verification Required",
                error_message="Your form session expired or failed CSRF verification. Please return and resubmit the form.",
            ),
            400,
        )

    @app.errorhandler(404)
    def handle_not_found(_error: Exception):
        return (
            render_template(
                "errors/404.html",
                error_code=404,
                error_title="Resource Not Found",
                error_message="The page or security endpoint you requested does not exist or has moved.",
            ),
            404,
        )

    @app.errorhandler(403)
    def handle_forbidden(_error: Exception):
        return redirect(url_for("auth.login"))

    @app.errorhandler(500)
    def handle_internal_error(_error: Exception):
        app.logger.error("Unhandled internal server error on %s", request.path)
        return render_template("errors/500.html"), 500
