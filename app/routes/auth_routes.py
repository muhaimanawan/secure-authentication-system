"""Authentication routes: registration, login, logout, and secure password reset."""

from __future__ import annotations

import secrets
import smtplib
import sqlite3
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from app.forms.auth_forms import (
    ForgotPasswordForm,
    LoginForm,
    LogoutForm,
    RegistrationForm,
    ResetPasswordForm,
)
from app.models.user_model import (
    consume_reset_token_and_update_password,
    create_password_reset_token,
    create_user,
    get_user_by_email,
    get_valid_reset_token,
    record_login_activity,
    update_last_login,
)
from app.security.hashing import hash_password, hash_reset_token, verify_password
from app.security.rate_limiter import (
    check_login_rate_limits,
    check_rate_limit,
    clear_login_failures,
    record_failed_attempt,
    record_login_failure,
)
from app.security.session_manager import (
    clear_authenticated_session,
    establish_authenticated_session,
    is_safe_redirect_target,
)
from app.security.validators import evaluate_password_strength

auth_bp = Blueprint("auth", __name__)

# Precomputed dummy Scrypt hash used to equalize verification timing when email is unknown.
_TIMING_MITIGATION_HASH = hash_password("AegisAuth!TimingMitigation#2026")


def _client_ip() -> str:
    """Return remote client IP safely without trusting spoofable headers by default."""
    return (request.remote_addr or "127.0.0.1")[:45]


def _client_user_agent() -> str:
    """Return sanitized user-agent string for audit records."""
    return (request.headers.get("User-Agent") or "Unknown")[:200]


def _send_reset_email_if_configured(recipient_email: str, reset_url: str) -> bool:
    """Dispatch a password reset email when SMTP is configured. Returns True if sent."""
    mail_server = current_app.config.get("MAIL_SERVER")
    if not mail_server:
        return False

    msg = EmailMessage()
    msg["Subject"] = "AegisAuth Password Reset Request"
    msg["From"] = current_app.config.get("MAIL_FROM", "noreply@aegisauth.local")
    msg["To"] = recipient_email
    msg.set_content(
        "A password reset was requested for your AegisAuth account.\n\n"
        f"Reset link (valid for {current_app.config['RESET_TOKEN_EXPIRY_MINUTES']} minutes):\n"
        f"{reset_url}\n\n"
        "If you did not request this, you may safely ignore this message."
    )

    port = int(current_app.config.get("MAIL_PORT", 587))
    use_tls = bool(current_app.config.get("MAIL_USE_TLS", True))
    username = current_app.config.get("MAIL_USERNAME") or ""
    password = current_app.config.get("MAIL_PASSWORD") or ""

    with smtplib.SMTP(mail_server, port, timeout=10) as smtp:
        if use_tls:
            smtp.starttls()
        if username and password:
            smtp.login(username, password)
        smtp.send_message(msg)
    return True


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Register a new user account with Scrypt password hashing."""
    if g.current_user is not None:
        return redirect(url_for("dashboard.index"))

    form = RegistrationForm()
    if form.validate_on_submit():
        hashed_pw = hash_password(form.password.data)
        try:
            create_user(
                full_name=form.full_name.data,
                username=form.username.data,
                email=form.email.data,
                password_hash=hashed_pw,
                terms_accepted=bool(form.terms_accepted.data),
            )
        except sqlite3.IntegrityError:
            flash(
                "An account with this email or username already exists.",
                "danger",
            )
            return render_template("register.html", form=form), 409

        flash(
            "Account created securely with Scrypt hashing. You can now sign in.",
            "success",
        )
        return redirect(url_for("auth.login"))

    status_code = 400 if request.method == "POST" else 200
    return render_template("register.html", form=form), status_code


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate a user via Scrypt verification, rate limiting, and session regeneration."""
    if g.current_user is not None:
        return redirect(url_for("dashboard.index"))

    form = LoginForm()
    next_target = request.args.get("next") or request.form.get("next")
    client_ip = _client_ip()
    user_agent = _client_user_agent()

    if form.validate_on_submit():
        email = form.email.data
        password = form.password.data

        allowed, retry_after = check_login_rate_limits(client_ip, email)
        if not allowed:
            minutes_wait = max(1, (retry_after + 59) // 60)
            existing_user = get_user_by_email(email)
            record_login_activity(
                user_id=existing_user["id"] if existing_user else None,
                attempted_email=email,
                status="locked",
                ip_address=client_ip,
                user_agent=user_agent,
                failure_reason="rate_limited",
            )
            flash(
                f"Too many failed login attempts. Please wait approximately {minutes_wait} minute(s) before trying again.",
                "danger",
            )
            return (
                render_template(
                    "login.html",
                    form=form,
                    next_target=next_target,
                    rate_limited=True,
                ),
                429,
            )

        user = get_user_by_email(email)
        if user is None:
            # Equalize timing so unknown emails are not trivially distinguishable.
            verify_password(_TIMING_MITIGATION_HASH, password)
            password_ok = False
        else:
            password_ok = bool(user["is_active"]) and verify_password(
                user["password_hash"], password
            )

        if password_ok and user is not None:
            clear_login_failures(client_ip, email)
            update_last_login(user["id"])
            establish_authenticated_session(user, remember_me=bool(form.remember_me.data))
            record_login_activity(
                user_id=user["id"],
                attempted_email=email,
                status="success",
                ip_address=client_ip,
                user_agent=user_agent,
            )
            flash(f"Welcome back, {user['full_name']}.", "success")
            if is_safe_redirect_target(next_target):
                return redirect(next_target)
            return redirect(url_for("dashboard.index"))

        is_now_locked, retry_after = record_login_failure(client_ip, email)
        record_login_activity(
            user_id=user["id"] if user else None,
            attempted_email=email,
            status="locked" if is_now_locked else "failed",
            ip_address=client_ip,
            user_agent=user_agent,
            failure_reason="rate_limited" if is_now_locked else "invalid_credentials",
        )
        if is_now_locked:
            minutes_wait = max(1, (retry_after + 59) // 60)
            flash(
                f"Too many failed login attempts. Login is temporarily locked for {minutes_wait} minute(s).",
                "danger",
            )
            return (
                render_template(
                    "login.html",
                    form=form,
                    next_target=next_target,
                    rate_limited=True,
                ),
                429,
            )

        flash("Invalid email or password.", "danger")
        return (
            render_template("login.html", form=form, next_target=next_target),
            401,
        )

    status_code = 400 if request.method == "POST" else 200
    return (
        render_template("login.html", form=form, next_target=next_target),
        status_code,
    )


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """Terminate the current authenticated session cleanly via CSRF-protected POST."""
    form = LogoutForm()
    if not form.validate_on_submit():
        flash("Invalid logout request.", "warning")
        return redirect(url_for("main.index"))

    user = g.current_user
    if user is not None:
        record_login_activity(
            user_id=user["id"],
            attempted_email=user["email"],
            status="logout",
            ip_address=_client_ip(),
            user_agent=_client_user_agent(),
        )

    clear_authenticated_session()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """Non-enumerating password reset request workflow."""
    if g.current_user is not None:
        return redirect(url_for("dashboard.index"))

    form = ForgotPasswordForm()
    smtp_configured = bool(current_app.config.get("MAIL_SERVER"))

    if form.validate_on_submit():
        client_ip = _client_ip()
        allowed, _retry = check_rate_limit("reset_ip", client_ip)
        if not allowed:
            flash(
                "Too many reset requests from your address. Please wait before trying again.",
                "danger",
            )
            return (
                render_template(
                    "forgot_password.html",
                    form=form,
                    smtp_configured=smtp_configured,
                ),
                429,
            )

        record_failed_attempt(
            "reset_ip",
            client_ip,
            max_attempts=current_app.config["RESET_MAX_ATTEMPTS"],
            window_minutes=current_app.config["RESET_WINDOW_MINUTES"],
            lockout_minutes=current_app.config["RESET_WINDOW_MINUTES"],
        )

        email = form.email.data
        user = get_user_by_email(email)
        if user is not None and user["is_active"]:
            raw_token = secrets.token_urlsafe(32)
            token_hash = hash_reset_token(raw_token)
            expires_at = (
                datetime.now(timezone.utc)
                + timedelta(minutes=int(current_app.config["RESET_TOKEN_EXPIRY_MINUTES"]))
            ).isoformat()

            create_password_reset_token(
                user_id=user["id"],
                token_hash=token_hash,
                expires_at_iso=expires_at,
                requested_ip=client_ip,
            )

            if smtp_configured:
                reset_url = url_for("auth.reset_password", token=raw_token, _external=True)
                try:
                    _send_reset_email_if_configured(user["email"], reset_url)
                except OSError:
                    # Never expose internal SMTP errors or tokens to the client.
                    pass

        flash(
            "If an active account exists for that email address, a secure password reset instruction has been processed.",
            "info",
        )
        return redirect(url_for("auth.forgot_password"))

    return render_template(
        "forgot_password.html",
        form=form,
        smtp_configured=smtp_configured,
    )


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token: str):
    """Complete a password reset using a single-use, time-limited cryptographic token."""
    if g.current_user is not None:
        return redirect(url_for("dashboard.index"))

    token_hash = hash_reset_token(token)
    token_record = get_valid_reset_token(token_hash)
    if token_record is None:
        flash("This password reset link is invalid or has expired.", "danger")
        return render_template("reset_password.html", form=None, token_valid=False), 400

    form = ResetPasswordForm()
    if form.validate_on_submit():
        strength = evaluate_password_strength(form.password.data)
        if not strength["valid"]:
            flash("Password does not meet minimum security requirements.", "danger")
            return (
                render_template("reset_password.html", form=form, token_valid=True),
                400,
            )

        new_hash = hash_password(form.password.data)
        try:
            consume_reset_token_and_update_password(
                token_id=int(token_record["id"]),
                user_id=int(token_record["user_id"]),
                new_password_hash=new_hash,
            )
        except sqlite3.IntegrityError:
            flash("This password reset link has already been used.", "danger")
            return render_template("reset_password.html", form=None, token_valid=False), 400

        record_login_activity(
            user_id=int(token_record["user_id"]),
            attempted_email=None,
            status="password_reset",
            ip_address=_client_ip(),
            user_agent=_client_user_agent(),
        )
        flash(
            "Your password has been reset securely. Please sign in with your new password.",
            "success",
        )
        return redirect(url_for("auth.login"))

    status_code = 400 if request.method == "POST" else 200
    return render_template("reset_password.html", form=form, token_valid=True), status_code
