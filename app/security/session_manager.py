"""Secure session lifecycle management, regeneration, and route protection."""

from __future__ import annotations

import secrets
import time
from datetime import datetime, timezone
from functools import wraps
from typing import Any, Callable, Dict, Optional

from flask import current_app, flash, g, redirect, request, session, url_for

from app.models.user_model import get_safe_user_by_id


def establish_authenticated_session(user: Dict[str, Any], remember_me: bool = False) -> None:
    """Regenerate the session cleanly and bind authenticated user metadata.

    Clearing the existing session before populating authentication keys prevents
    session-fixation attacks.
    """
    session.clear()
    now_epoch = int(time.time())
    now_iso = datetime.now(timezone.utc).isoformat()

    session["session_nonce"] = secrets.token_urlsafe(16)
    session["user_id"] = int(user["id"])
    session["username"] = user["username"]
    session["authenticated_at"] = now_epoch
    session["authenticated_at_iso"] = now_iso
    session["last_active_at"] = now_epoch
    session["remember_me"] = bool(remember_me)
    session.permanent = bool(remember_me)


def clear_authenticated_session() -> None:
    """Destroy all session state cleanly on logout or expiry."""
    session.clear()


def _is_session_expired() -> bool:
    """Evaluate server-side idle and absolute session expiration policies."""
    now_epoch = int(time.time())
    auth_at = session.get("authenticated_at")
    last_active = session.get("last_active_at")
    if not isinstance(auth_at, int) or not isinstance(last_active, int):
        return True

    idle_minutes = int(current_app.config["SESSION_IDLE_TIMEOUT_MINUTES"])
    abs_minutes = int(current_app.config["SESSION_ABSOLUTE_LIFETIME_MINUTES"])

    if session.get("remember_me"):
        remember_days = int(current_app.config["REMEMBER_ME_DAYS"])
        max_remember_seconds = remember_days * 86400
        if now_epoch - auth_at > max_remember_seconds:
            return True
        if now_epoch - last_active > max_remember_seconds:
            return True
        return False

    if now_epoch - last_active > idle_minutes * 60:
        return True
    if now_epoch - auth_at > abs_minutes * 60:
        return True
    return False


def get_current_authenticated_user() -> Optional[Dict[str, Any]]:
    """Return the verified current user or None if unauthenticated/expired."""
    user_id = session.get("user_id")
    if not user_id or not session.get("session_nonce"):
        return None

    if _is_session_expired():
        clear_authenticated_session()
        return None

    user = get_safe_user_by_id(int(user_id))
    if not user:
        clear_authenticated_session()
        return None

    # Invalidate older sessions if the user's password was changed or reset.
    auth_iso = session.get("authenticated_at_iso")
    pwd_updated_iso = user.get("password_updated_at")
    if auth_iso and pwd_updated_iso:
        if datetime.fromisoformat(pwd_updated_iso) > datetime.fromisoformat(auth_iso):
            clear_authenticated_session()
            return None

    session["last_active_at"] = int(time.time())
    return user


def is_safe_redirect_target(target: str | None) -> bool:
    """Allow only relative internal paths to prevent open-redirect attacks."""
    if not target:
        return False
    return target.startswith("/") and not target.startswith("//") and "\\" not in target


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    """Protect routes from unauthorized or expired session access."""

    @wraps(view)
    def wrapped_view(*args: Any, **kwargs: Any) -> Any:
        user = getattr(g, "current_user", None)
        if user is None:
            user = get_current_authenticated_user()
            g.current_user = user

        if user is None:
            flash("Please sign in to access your secure dashboard.", "warning")
            next_path = request.full_path.rstrip("?")
            if is_safe_redirect_target(next_path):
                return redirect(url_for("auth.login", next=next_path))
            return redirect(url_for("auth.login"))

        return view(*args, **kwargs)

    return wrapped_view
