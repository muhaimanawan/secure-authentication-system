"""Input validation, sanitization, and password strength policy enforcement."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from email_validator import EmailNotValidError, validate_email as _validate_email_lib

USERNAME_REGEX = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{1,30}[A-Za-z0-9])$")
FULL_NAME_REGEX = re.compile(r"^[A-Za-z][A-Za-z\s'.-]{1,78}[A-Za-z.]$")

# Compact list of high-frequency compromised passwords to reject outright.
COMMON_WEAK_PASSWORDS = {
    "password",
    "password123",
    "12345678",
    "123456789",
    "qwerty123",
    "admin123",
    "letmein123",
    "welcome123",
    "iloveyou",
    "abc12345",
    "P@ssword1",
    "Passw0rd!",
}


def sanitize_text(value: str | None) -> str:
    """Strip leading/trailing whitespace and remove ASCII control characters."""
    if not value:
        return ""
    cleaned = "".join(ch for ch in value if ord(ch) >= 32 and ord(ch) != 127)
    return " ".join(cleaned.strip().split())


def normalize_email(email: str | None) -> str:
    """Normalize an email address to lowercase stripped format."""
    if not email:
        return ""
    return "".join(ch for ch in email.strip() if ord(ch) >= 32 and ord(ch) != 127).lower()


def normalize_username(username: str | None) -> str:
    """Clean whitespace and control characters from a username."""
    if not username:
        return ""
    return "".join(ch for ch in username.strip() if ord(ch) >= 32 and ord(ch) != 127)


def validate_full_name(name: str) -> Tuple[bool, str]:
    """Validate that full name is realistic, safe, and within length bounds."""
    cleaned = sanitize_text(name)
    if len(cleaned) < 2 or len(cleaned) > 80:
        return False, "Full name must be between 2 and 80 characters."
    if not FULL_NAME_REGEX.match(cleaned):
        return (
            False,
            "Full name may only contain letters, spaces, apostrophes, periods, and hyphens.",
        )
    return True, ""


def validate_username_format(username: str) -> Tuple[bool, str]:
    """Validate username rules (3-32 chars, alphanumeric with . _ -)."""
    cleaned = normalize_username(username)
    if len(cleaned) < 3 or len(cleaned) > 32:
        return False, "Username must be between 3 and 32 characters."
    if not USERNAME_REGEX.match(cleaned):
        return (
            False,
            "Username must start and end with a letter or digit and use only letters, digits, '.', '_', or '-'.",
        )
    return True, ""


def validate_email_format(email: str) -> Tuple[bool, str, str]:
    """Validate email syntax and return (is_valid, normalized_email, error_message)."""
    cleaned = normalize_email(email)
    if not cleaned or len(cleaned) > 254:
        return False, "", "Please enter a valid email address (max 254 characters)."
    try:
        info = _validate_email_lib(cleaned, check_deliverability=False)
        return True, info.normalized.lower(), ""
    except EmailNotValidError:
        return False, "", "Please enter a valid email address."


def evaluate_password_strength(password: str) -> Dict[str, Any]:
    """Evaluate password against minimum security policy and return strength metrics."""
    if not password:
        return {
            "valid": False,
            "score": 0,
            "label": "Empty",
            "checks": {
                "min_length": False,
                "uppercase": False,
                "lowercase": False,
                "digit": False,
                "special": False,
                "not_common": False,
            },
            "errors": ["Password is required."],
        }

    checks = {
        "min_length": len(password) >= 8,
        "uppercase": any(ch.isupper() for ch in password),
        "lowercase": any(ch.islower() for ch in password),
        "digit": any(ch.isdigit() for ch in password),
        "special": any(not ch.isalnum() and not ch.isspace() for ch in password),
        "not_common": password.lower() not in {p.lower() for p in COMMON_WEAK_PASSWORDS},
    }

    errors: List[str] = []
    if not checks["min_length"]:
        errors.append("At least 8 characters required.")
    if len(password) > 128:
        errors.append("Password must not exceed 128 characters.")
    if not checks["uppercase"]:
        errors.append("Include at least one uppercase letter (A-Z).")
    if not checks["lowercase"]:
        errors.append("Include at least one lowercase letter (a-z).")
    if not checks["digit"]:
        errors.append("Include at least one number (0-9).")
    if not checks["special"]:
        errors.append("Include at least one special character (e.g., !@#$%^&*).")
    if not checks["not_common"]:
        errors.append("This password is too common; choose a unique passphrase.")

    score = 0
    if checks["min_length"]:
        score += 25
    if len(password) >= 12:
        score += 15
    if checks["uppercase"]:
        score += 15
    if checks["lowercase"]:
        score += 15
    if checks["digit"]:
        score += 15
    if checks["special"]:
        score += 15
    if not checks["not_common"]:
        score = min(score, 20)

    if score >= 85 and all(checks.values()):
        label = "Very Strong"
    elif score >= 70 and all(checks.values()):
        label = "Strong"
    elif score >= 45:
        label = "Fair"
    else:
        label = "Weak"

    is_valid = all(checks.values()) and len(password) <= 128
    return {
        "valid": is_valid,
        "score": score,
        "label": label,
        "checks": checks,
        "errors": errors,
    }
