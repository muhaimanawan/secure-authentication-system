"""Protected user dashboard routes."""

from __future__ import annotations

from datetime import datetime
from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for

from app.forms.auth_forms import ChangePasswordForm
from app.models.user_model import (
    get_recent_login_activity,
    get_safe_user_by_id,
    get_user_activity_summary,
    get_user_auth_by_id,
    record_login_activity,
    update_user_password,
)
from app.security.hashing import hash_password, verify_password
from app.security.session_manager import establish_authenticated_session, login_required

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/dashboard")


def _format_iso_display(iso_value: str | None) -> str:
    """Format an ISO-8601 UTC timestamp for clean dashboard presentation."""
    if not iso_value:
        return "First session"
    try:
        dt = datetime.fromisoformat(iso_value)
        return dt.strftime("%b %d, %Y at %H:%M UTC")
    except ValueError:
        return iso_value


@dashboard_bp.route("/")
@login_required
def index():
    """Render the authenticated user's personal security dashboard."""
    user = g.current_user
    recent_activity = get_recent_login_activity(int(user["id"]), limit=12)
    activity_summary = get_user_activity_summary(int(user["id"]))

    formatted_activity = [
        {
            **item,
            "formatted_time": _format_iso_display(item["created_at"]),
        }
        for item in recent_activity
    ]

    change_password_form = ChangePasswordForm()
    session_info = {
        "remember_me": bool(session.get("remember_me", False)),
        "idle_timeout_minutes": current_app.config["SESSION_IDLE_TIMEOUT_MINUTES"],
        "remember_days": current_app.config["REMEMBER_ME_DAYS"],
        "created_display": _format_iso_display(user.get("created_at")),
        "last_login_display": _format_iso_display(user.get("last_login_at")),
        "password_updated_display": _format_iso_display(user.get("password_updated_at")),
    }

    return render_template(
        "dashboard.html",
        user=user,
        recent_activity=formatted_activity,
        activity_summary=activity_summary,
        session_info=session_info,
        change_password_form=change_password_form,
    )


@dashboard_bp.route("/change-password", methods=["POST"])
@login_required
def change_password():
    """Allow an authenticated user to rotate their own password securely."""
    user = g.current_user
    form = ChangePasswordForm()

    if not form.validate_on_submit():
        for errors in form.errors.values():
            for err in errors:
                flash(err, "danger")
        return redirect(url_for("dashboard.index"))

    auth_user = get_user_auth_by_id(int(user["id"]))
    if auth_user is None or not verify_password(
        auth_user["password_hash"], form.current_password.data
    ):
        flash("Current password verification failed.", "danger")
        return redirect(url_for("dashboard.index"))

    if verify_password(auth_user["password_hash"], form.new_password.data):
        flash("New password must be different from your current password.", "warning")
        return redirect(url_for("dashboard.index"))

    new_hash = hash_password(form.new_password.data)
    update_user_password(int(user["id"]), new_hash)

    refreshed_user = get_safe_user_by_id(int(user["id"])) or user
    remember_me = bool(session.get("remember_me", False))
    establish_authenticated_session(refreshed_user, remember_me=remember_me)

    record_login_activity(
        user_id=int(user["id"]),
        attempted_email=user["email"],
        status="password_changed",
        ip_address=(request.remote_addr or "127.0.0.1")[:45],
        user_agent=(request.headers.get("User-Agent") or "Unknown")[:200],
    )
    flash("Password updated and re-hashed with a fresh Scrypt salt.", "success")
    return redirect(url_for("dashboard.index"))
