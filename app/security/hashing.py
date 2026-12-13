"""Password hashing and verification using Werkzeug Scrypt."""

from __future__ import annotations

import hashlib
import hmac
from typing import Dict

from werkzeug.security import check_password_hash, generate_password_hash

# Explicitly enforce Scrypt with a 16-byte cryptographically random salt.
SCRYPT_METHOD = "scrypt"
SCRYPT_SALT_LENGTH = 16


def hash_password(plain_password: str) -> str:
    """Hash a password using Werkzeug's Scrypt implementation with a unique salt."""
    if not plain_password:
        raise ValueError("Password cannot be empty.")
    return generate_password_hash(
        plain_password,
        method=SCRYPT_METHOD,
        salt_length=SCRYPT_SALT_LENGTH,
    )


def verify_password(stored_hash: str, candidate_password: str) -> bool:
    """Verify a candidate password against a stored Scrypt hash in constant time."""
    if not stored_hash or not candidate_password:
        return False
    return check_password_hash(stored_hash, candidate_password)


def is_scrypt_hash(stored_hash: str) -> bool:
    """Return True if the hash string uses the Scrypt algorithm."""
    return isinstance(stored_hash, str) and stored_hash.startswith("scrypt:")


def inspect_scrypt_hash(scrypt_hash: str) -> Dict[str, str]:
    """Parse a Werkzeug Scrypt hash string into educational anatomy components.

    Used strictly for dummy passwords in the Security Center demonstration.
    Format: scrypt:N:r:p$salt$derived_key_hex
    """
    parts = scrypt_hash.split("$")
    if len(parts) != 3:
        return {
            "algorithm": "scrypt",
            "parameters": "unknown",
            "salt": "unknown",
            "digest": "unknown",
        }

    method_section, salt_section, digest_section = parts
    method_parts = method_section.split(":")
    algo = method_parts[0] if method_parts else "scrypt"
    params = (
        f"N={method_parts[1]}, r={method_parts[2]}, p={method_parts[3]}"
        if len(method_parts) == 4
        else method_section
    )
    return {
        "algorithm": algo,
        "parameters": params,
        "salt": salt_section,
        "digest": digest_section,
    }


def hash_reset_token(raw_token: str) -> str:
    """Hash a high-entropy password reset token with SHA-256 before DB storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def constant_time_equals(val_a: str, val_b: str) -> bool:
    """Compare two strings using constant-time comparison."""
    return hmac.compare_digest(val_a.encode("utf-8"), val_b.encode("utf-8"))
