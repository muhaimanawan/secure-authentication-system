"""Database-backed rate limiting for login and password reset protection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Tuple

from flask import current_app

from app.models.database import db_transaction, get_db


def _now() -> datetime:
    return datetime.now(timezone.utc)


def check_rate_limit(scope: str, identifier: str) -> Tuple[bool, int]:
    """Check whether an identifier in a given scope is currently rate-limited.

    Returns (is_allowed, retry_after_seconds).
    """
    row = get_db().execute(
        """
        SELECT attempt_count, window_start, locked_until
        FROM rate_limits
        WHERE scope = ? AND identifier = ?
        """,
        (scope, identifier),
    ).fetchone()

    if not row:
        return True, 0

    now = _now()
    locked_until_str = row["locked_until"]
    if locked_until_str:
        locked_until = datetime.fromisoformat(locked_until_str)
        if now < locked_until:
            retry_after = max(1, int((locked_until - now).total_seconds()))
            return False, retry_after

    return True, 0


def record_failed_attempt(
    scope: str,
    identifier: str,
    *,
    max_attempts: int,
    window_minutes: int,
    lockout_minutes: int,
) -> Tuple[bool, int, int]:
    """Record a failed attempt and lock the identifier if threshold is exceeded.

    Returns (is_locked, remaining_attempts, retry_after_seconds).
    """
    now = _now()
    now_iso = now.isoformat()
    window_delta = timedelta(minutes=window_minutes)

    with db_transaction() as db:
        row = db.execute(
            """
            SELECT attempt_count, window_start, locked_until
            FROM rate_limits
            WHERE scope = ? AND identifier = ?
            """,
            (scope, identifier),
        ).fetchone()

        if row is None:
            new_count = 1
            locked_until = (
                (now + timedelta(minutes=lockout_minutes)).isoformat()
                if new_count >= max_attempts
                else None
            )
            db.execute(
                """
                INSERT INTO rate_limits (
                    scope, identifier, attempt_count, window_start, locked_until, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (scope, identifier, new_count, now_iso, locked_until, now_iso),
            )
        else:
            locked_until_str = row["locked_until"]
            if locked_until_str:
                locked_until_dt = datetime.fromisoformat(locked_until_str)
                if now < locked_until_dt:
                    retry_after = max(1, int((locked_until_dt - now).total_seconds()))
                    return True, 0, retry_after

            window_start = datetime.fromisoformat(row["window_start"])
            if now - window_start > window_delta or locked_until_str is not None:
                new_count = 1
                new_window_start = now_iso
            else:
                new_count = int(row["attempt_count"]) + 1
                new_window_start = row["window_start"]

            locked_until = (
                (now + timedelta(minutes=lockout_minutes)).isoformat()
                if new_count >= max_attempts
                else None
            )
            db.execute(
                """
                UPDATE rate_limits
                SET attempt_count = ?, window_start = ?, locked_until = ?, updated_at = ?
                WHERE scope = ? AND identifier = ?
                """,
                (new_count, new_window_start, locked_until, now_iso, scope, identifier),
            )

        if new_count >= max_attempts:
            return True, 0, lockout_minutes * 60
        return False, max(0, max_attempts - new_count), 0


def reset_rate_limit(scope: str, identifier: str) -> None:
    """Clear rate-limit counters for an identifier after successful authentication."""
    with db_transaction() as db:
        db.execute(
            "DELETE FROM rate_limits WHERE scope = ? AND identifier = ?",
            (scope, identifier),
        )


def check_login_rate_limits(ip_address: str, email: str) -> Tuple[bool, int]:
    """Check both IP-based and account-identifier-based login rate limits."""
    ip_allowed, ip_retry = check_rate_limit("login_ip", ip_address)
    if not ip_allowed:
        return False, ip_retry

    if email:
        email_allowed, email_retry = check_rate_limit("login_email", email.lower())
        if not email_allowed:
            return False, email_retry

    return True, 0


def record_login_failure(ip_address: str, email: str) -> Tuple[bool, int]:
    """Record failed login attempt against both IP and normalized email."""
    max_attempts = current_app.config["LOGIN_MAX_ATTEMPTS"]
    window_minutes = current_app.config["LOGIN_WINDOW_MINUTES"]
    lockout_minutes = current_app.config["LOGIN_LOCKOUT_MINUTES"]

    ip_locked, _, ip_retry = record_failed_attempt(
        "login_ip",
        ip_address,
        max_attempts=max_attempts * 2,  # Higher IP threshold for shared campus networks
        window_minutes=window_minutes,
        lockout_minutes=lockout_minutes,
    )
    email_locked, _, email_retry = record_failed_attempt(
        "login_email",
        email.lower(),
        max_attempts=max_attempts,
        window_minutes=window_minutes,
        lockout_minutes=lockout_minutes,
    )
    if ip_locked or email_locked:
        return True, max(ip_retry, email_retry)
    return False, 0


def clear_login_failures(ip_address: str, email: str) -> None:
    """Reset failed login tracking upon successful authentication."""
    reset_rate_limit("login_ip", ip_address)
    if email:
        reset_rate_limit("login_email", email.lower())
