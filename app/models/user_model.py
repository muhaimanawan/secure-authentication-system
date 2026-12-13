"""Parameterized data-access layer for users, login activity, and reset tokens."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.models.database import db_transaction, get_db


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def mask_email(email: str) -> str:
    """Return a privacy-preserving masked email for audit trails."""
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    elif len(local) == 2:
        masked_local = local[0] + "*"
    else:
        masked_local = local[0] + ("*" * min(len(local) - 2, 4)) + local[-1]
    return f"{masked_local}@{domain}"


def create_user(
    *,
    full_name: str,
    username: str,
    email: str,
    password_hash: str,
    terms_accepted: bool = True,
) -> int:
    """Insert a new user with a hashed password and return the new user ID."""
    now = utc_now_iso()
    with db_transaction() as db:
        cursor = db.execute(
            """
            INSERT INTO users (
                full_name,
                username,
                email,
                password_hash,
                hash_algorithm,
                is_active,
                terms_accepted,
                created_at,
                updated_at,
                password_updated_at
            ) VALUES (?, ?, ?, ?, 'scrypt', 1, ?, ?, ?, ?)
            """,
            (
                full_name,
                username,
                email.lower(),
                password_hash,
                1 if terms_accepted else 0,
                now,
                now,
                now,
            ),
        )
        return int(cursor.lastrowid)


def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    """Fetch full user record by email (case-insensitive) for authentication."""
    row = get_db().execute(
        """
        SELECT id, full_name, username, email, password_hash, hash_algorithm,
               is_active, created_at, updated_at, password_updated_at, last_login_at
        FROM users
        WHERE email = ?
        """,
        (email.lower(),),
    ).fetchone()
    return dict(row) if row else None


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    """Fetch public user metadata by username (case-insensitive)."""
    row = get_db().execute(
        """
        SELECT id, full_name, username, email, hash_algorithm,
               is_active, created_at, updated_at, password_updated_at, last_login_at
        FROM users
        WHERE username = ?
        """,
        (username,),
    ).fetchone()
    return dict(row) if row else None


def get_safe_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    """Fetch user profile metadata by ID without exposing password_hash."""
    row = get_db().execute(
        """
        SELECT id, full_name, username, email, hash_algorithm,
               is_active, terms_accepted, created_at, updated_at,
               password_updated_at, last_login_at
        FROM users
        WHERE id = ? AND is_active = 1
        """,
        (user_id,),
    ).fetchone()
    return dict(row) if row else None


def get_user_auth_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    """Fetch user record including password_hash for authenticated password verification."""
    row = get_db().execute(
        """
        SELECT id, full_name, username, email, password_hash, hash_algorithm,
               is_active, created_at, updated_at, password_updated_at, last_login_at
        FROM users
        WHERE id = ? AND is_active = 1
        """,
        (user_id,),
    ).fetchone()
    return dict(row) if row else None


def email_exists(email: str) -> bool:
    """Return True if an email is already registered."""
    row = get_db().execute(
        "SELECT 1 FROM users WHERE email = ? LIMIT 1",
        (email.lower(),),
    ).fetchone()
    return row is not None


def username_exists(username: str) -> bool:
    """Return True if a username is already registered."""
    row = get_db().execute(
        "SELECT 1 FROM users WHERE username = ? LIMIT 1",
        (username,),
    ).fetchone()
    return row is not None


def update_last_login(user_id: int) -> None:
    """Update the user's last_login_at timestamp."""
    now = utc_now_iso()
    with db_transaction() as db:
        db.execute(
            "UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?",
            (now, now, user_id),
        )


def update_user_password(user_id: int, new_password_hash: str) -> None:
    """Update a user's Scrypt password hash and password_updated_at timestamp."""
    now = utc_now_iso()
    with db_transaction() as db:
        db.execute(
            """
            UPDATE users
            SET password_hash = ?, hash_algorithm = 'scrypt',
                password_updated_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (new_password_hash, now, now, user_id),
        )


def record_login_activity(
    *,
    user_id: Optional[int],
    attempted_email: Optional[str],
    status: str,
    ip_address: str,
    user_agent: str,
    failure_reason: Optional[str] = None,
) -> None:
    """Record an authentication event safely without any sensitive credentials."""
    safe_ua = (user_agent or "Unknown")[:200]
    safe_ip = (ip_address or "0.0.0.0")[:45]
    safe_email = mask_email(attempted_email) if attempted_email else None
    with db_transaction() as db:
        db.execute(
            """
            INSERT INTO login_activity (
                user_id, attempted_email, status, ip_address,
                user_agent, failure_reason, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, safe_email, status, safe_ip, safe_ua, failure_reason, utc_now_iso()),
        )


def get_recent_login_activity(user_id: int, limit: int = 12) -> List[Dict[str, Any]]:
    """Fetch recent login activity strictly scoped to the given user_id."""
    rows = get_db().execute(
        """
        SELECT id, status, ip_address, user_agent, failure_reason, created_at
        FROM login_activity
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT ?
        """,
        (user_id, limit),
    ).fetchall()
    return [dict(row) for row in rows]


def get_user_activity_summary(user_id: int) -> Dict[str, int]:
    """Return aggregated activity counts strictly for the authenticated user."""
    rows = get_db().execute(
        """
        SELECT status, COUNT(*) AS total
        FROM login_activity
        WHERE user_id = ?
        GROUP BY status
        """,
        (user_id,),
    ).fetchall()
    summary = {
        "success": 0,
        "failed": 0,
        "locked": 0,
        "logout": 0,
        "password_changed": 0,
        "password_reset": 0,
    }
    for row in rows:
        if row["status"] in summary:
            summary[row["status"]] = int(row["total"])
    return summary


def create_password_reset_token(
    *,
    user_id: int,
    token_hash: str,
    expires_at_iso: str,
    requested_ip: str,
) -> None:
    """Invalidate previous unused tokens for the user and store a new hashed reset token."""
    now = utc_now_iso()
    with db_transaction() as db:
        db.execute(
            """
            UPDATE password_reset_tokens
            SET used_at = ?
            WHERE user_id = ? AND used_at IS NULL
            """,
            (now, user_id),
        )
        db.execute(
            """
            INSERT INTO password_reset_tokens (
                user_id, token_hash, expires_at, requested_ip, created_at
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (user_id, token_hash, expires_at_iso, requested_ip[:45], now),
        )


def get_valid_reset_token(token_hash: str) -> Optional[Dict[str, Any]]:
    """Retrieve a reset token record if unused and not expired."""
    row = get_db().execute(
        """
        SELECT id, user_id, token_hash, expires_at, used_at, created_at
        FROM password_reset_tokens
        WHERE token_hash = ?
        LIMIT 1
        """,
        (token_hash,),
    ).fetchone()
    if not row:
        return None
    record = dict(row)
    if record["used_at"] is not None:
        return None
    expires_at = datetime.fromisoformat(record["expires_at"])
    if datetime.now(timezone.utc) >= expires_at:
        return None
    return record


def consume_reset_token_and_update_password(
    *,
    token_id: int,
    user_id: int,
    new_password_hash: str,
) -> None:
    """Atomically mark a reset token used and update the user's Scrypt password hash."""
    now = utc_now_iso()
    with db_transaction() as db:
        cursor = db.execute(
            """
            UPDATE password_reset_tokens
            SET used_at = ?
            WHERE id = ? AND used_at IS NULL
            """,
            (now, token_id),
        )
        if cursor.rowcount != 1:
            raise sqlite3.IntegrityError("Password reset token already consumed.")
        db.execute(
            """
            UPDATE users
            SET password_hash = ?, hash_algorithm = 'scrypt',
                password_updated_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (new_password_hash, now, now, user_id),
        )
