"""Flask-WTF form definitions with strict validation and CSRF protection."""

from __future__ import annotations

from flask_wtf import FlaskForm
from wtforms import BooleanField, PasswordField, StringField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, ValidationError

from app.models.user_model import email_exists, username_exists
from app.security.validators import (
    evaluate_password_strength,
    normalize_email,
    normalize_username,
    sanitize_text,
    validate_email_format,
    validate_full_name,
    validate_username_format,
)


class RegistrationForm(FlaskForm):
    """User registration form enforcing identity and password policies."""

    full_name = StringField(
        "Full Name",
        validators=[
            DataRequired(message="Full name is required."),
            Length(min=2, max=80, message="Full name must be between 2 and 80 characters."),
        ],
    )
    username = StringField(
        "Username",
        validators=[
            DataRequired(message="Username is required."),
            Length(min=3, max=32, message="Username must be between 3 and 32 characters."),
        ],
    )
    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Length(max=254, message="Email address is too long."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(min=8, max=128, message="Password must be between 8 and 128 characters."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm Password",
        validators=[
            DataRequired(message="Please confirm your password."),
            EqualTo("password", message="Passwords do not match."),
        ],
    )
    terms_accepted = BooleanField(
        "I agree to the Terms of Service and Security Policy",
        validators=[
            DataRequired(message="You must accept the terms and security policy to register."),
        ],
    )
    submit = SubmitField("Create Account")

    def validate_full_name(self, field: StringField) -> None:
        cleaned = sanitize_text(field.data)
        field.data = cleaned
        ok, err = validate_full_name(cleaned)
        if not ok:
            raise ValidationError(err)

    def validate_username(self, field: StringField) -> None:
        cleaned = normalize_username(field.data)
        field.data = cleaned
        ok, err = validate_username_format(cleaned)
        if not ok:
            raise ValidationError(err)
        if username_exists(cleaned):
            raise ValidationError("This username is already taken. Please choose another.")

    def validate_email(self, field: StringField) -> None:
        ok, normalized, err = validate_email_format(field.data or "")
        if not ok:
            raise ValidationError(err)
        field.data = normalized
        if email_exists(normalized):
            raise ValidationError(
                "An account with this email address already exists. Try signing in instead."
            )

    def validate_password(self, field: PasswordField) -> None:
        result = evaluate_password_strength(field.data or "")
        if not result["valid"]:
            raise ValidationError(" ".join(result["errors"]))


class LoginForm(FlaskForm):
    """User login form."""

    email = StringField(
        "Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Length(max=254, message="Email address is too long."),
        ],
    )
    password = PasswordField(
        "Password",
        validators=[
            DataRequired(message="Password is required."),
            Length(max=128, message="Invalid credentials."),
        ],
    )
    remember_me = BooleanField("Remember me for 7 days")
    submit = SubmitField("Sign In")

    def validate_email(self, field: StringField) -> None:
        ok, normalized, err = validate_email_format(field.data or "")
        if not ok:
            raise ValidationError(err)
        field.data = normalized


class ForgotPasswordForm(FlaskForm):
    """Password reset request form (non-enumerating)."""

    email = StringField(
        "Account Email Address",
        validators=[
            DataRequired(message="Email address is required."),
            Length(max=254, message="Email address is too long."),
        ],
    )
    submit = SubmitField("Request Secure Reset")

    def validate_email(self, field: StringField) -> None:
        ok, normalized, err = validate_email_format(field.data or "")
        if not ok:
            raise ValidationError(err)
        field.data = normalize_email(normalized)


class ResetPasswordForm(FlaskForm):
    """Token-verified password reset form."""

    password = PasswordField(
        "New Password",
        validators=[
            DataRequired(message="New password is required."),
            Length(min=8, max=128, message="Password must be between 8 and 128 characters."),
        ],
    )
    confirm_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(message="Please confirm your new password."),
            EqualTo("password", message="Passwords do not match."),
        ],
    )
    submit = SubmitField("Reset Password")

    def validate_password(self, field: PasswordField) -> None:
        result = evaluate_password_strength(field.data or "")
        if not result["valid"]:
            raise ValidationError(" ".join(result["errors"]))


class ChangePasswordForm(FlaskForm):
    """Authenticated user password rotation form."""

    current_password = PasswordField(
        "Current Password",
        validators=[DataRequired(message="Current password is required.")],
    )
    new_password = PasswordField(
        "New Password",
        validators=[
            DataRequired(message="New password is required."),
            Length(min=8, max=128, message="Password must be between 8 and 128 characters."),
        ],
    )
    confirm_new_password = PasswordField(
        "Confirm New Password",
        validators=[
            DataRequired(message="Please confirm your new password."),
            EqualTo("new_password", message="New passwords do not match."),
        ],
    )
    submit = SubmitField("Update Password")

    def validate_new_password(self, field: PasswordField) -> None:
        result = evaluate_password_strength(field.data or "")
        if not result["valid"]:
            raise ValidationError(" ".join(result["errors"]))


class LogoutForm(FlaskForm):
    """CSRF-protected POST logout form."""

    submit = SubmitField("Sign Out")
