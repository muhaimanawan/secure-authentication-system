"""Application configuration classes for development, testing, and production."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = BASE_DIR / "instance"

load_dotenv(BASE_DIR / ".env")

_PLACEHOLDER_SECRET = "replace-with-a-long-random-secret-key-in-production"


def _get_bool_env(name: str, default: bool = False) -> bool:
    """Parse a boolean environment variable safely."""
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _get_int_env(name: str, default: int) -> int:
    """Parse a positive integer environment variable with fallback."""
    value = os.environ.get(name)
    if value is None:
        return default
    try:
        parsed = int(value)
        return parsed if parsed > 0 else default
    except ValueError:
        return default


def _load_or_create_dev_secret() -> str:
    """Return SECRET_KEY from environment or a generated dev-only key file."""
    env_secret = os.environ.get("SECRET_KEY", "").strip()
    if env_secret and env_secret != _PLACEHOLDER_SECRET:
        return env_secret

    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    dev_key_path = INSTANCE_DIR / ".dev_secret_key"
    if dev_key_path.exists():
        stored = dev_key_path.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored

    generated = secrets.token_hex(32)
    dev_key_path.write_text(generated, encoding="utf-8")
    return generated


class BaseConfig:
    """Base configuration shared across all environments."""

    APP_NAME = "AegisAuth"
    APP_SUBTITLE = "Secure Authentication System"

    # Database
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        str(INSTANCE_DIR / "auth_system.db"),
    )

    # Request limits
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MB

    # CSRF Protection
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Cookie & Session Security
    SESSION_COOKIE_NAME = "aegis_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _get_bool_env("SESSION_COOKIE_SECURE", False)
    SESSION_REFRESH_EACH_REQUEST = False

    SESSION_IDLE_TIMEOUT_MINUTES = _get_int_env("SESSION_IDLE_TIMEOUT_MINUTES", 30)
    SESSION_ABSOLUTE_LIFETIME_MINUTES = _get_int_env("SESSION_ABSOLUTE_LIFETIME_MINUTES", 480)
    REMEMBER_ME_DAYS = _get_int_env("REMEMBER_ME_DAYS", 7)
    PERMANENT_SESSION_LIFETIME = timedelta(days=REMEMBER_ME_DAYS)

    # Rate Limiting
    LOGIN_MAX_ATTEMPTS = _get_int_env("LOGIN_MAX_ATTEMPTS", 5)
    LOGIN_WINDOW_MINUTES = _get_int_env("LOGIN_WINDOW_MINUTES", 15)
    LOGIN_LOCKOUT_MINUTES = _get_int_env("LOGIN_LOCKOUT_MINUTES", 15)
    RESET_MAX_ATTEMPTS = _get_int_env("RESET_MAX_ATTEMPTS", 3)
    RESET_WINDOW_MINUTES = _get_int_env("RESET_WINDOW_MINUTES", 15)

    # Password Reset Token Lifetime
    RESET_TOKEN_EXPIRY_MINUTES = 15

    # Optional SMTP Configuration (never log credentials)
    MAIL_SERVER = os.environ.get("MAIL_SERVER", "").strip()
    MAIL_PORT = _get_int_env("MAIL_PORT", 587)
    MAIL_USE_TLS = _get_bool_env("MAIL_USE_TLS", True)
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "").strip()
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
    MAIL_FROM = os.environ.get("MAIL_FROM", "noreply@aegisauth.local").strip()


class DevelopmentConfig(BaseConfig):
    """Local development configuration (HTTP localhost only)."""

    DEBUG = True
    TESTING = False
    SECRET_KEY = _load_or_create_dev_secret()
    SESSION_COOKIE_SECURE = _get_bool_env("SESSION_COOKIE_SECURE", False)


class TestingConfig(BaseConfig):
    """Isolated configuration for automated pytest execution."""

    DEBUG = False
    TESTING = True
    SECRET_KEY = secrets.token_hex(32)
    SESSION_COOKIE_SECURE = False
    WTF_CSRF_ENABLED = True


class ProductionConfig(BaseConfig):
    """Hardened configuration for HTTPS production deployments."""

    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_SAMESITE = "Lax"

    def __init__(self) -> None:
        env_secret = os.environ.get("SECRET_KEY", "").strip()
        if not env_secret or env_secret == _PLACEHOLDER_SECRET or len(env_secret) < 32:
            raise RuntimeError(
                "Production requires a strong SECRET_KEY environment variable (>= 32 chars)."
            )
        self.SECRET_KEY = env_secret


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
