# Secure Authentication System – Login & Registration with Hashed Passwords (AegisAuth)

A modular, security-first web authentication application built with **Python Flask**, **SQLite**, **Flask-WTF**, and **Werkzeug Scrypt** for a university Information Security course.

---

## 1. Project Introduction

Credential compromise remains one of the leading causes of web application breaches. **AegisAuth** demonstrates how to engineer a production-structured registration, login, session management, and security-education platform without storing plain-text passwords, weak legacy hashes (MD5/SHA-1), or sensitive secrets.

## 2. Objectives

- Implement a complete user registration and login workflow backed by **Werkzeug Scrypt** password hashing with unique per-user salts.
- Enforce defense-in-depth protections against **CSRF**, **SQL injection**, **session fixation**, **brute-force credential stuffing**, and **open redirects**.
- Provide an authenticated user dashboard strictly scoped to the logged-in account, including audit activity and password rotation.
- Educate students and reviewers through an interactive **Security Center** explaining hashing, Scrypt, salts, and authentication flows.
- Verify all functional and security requirements via an automated **pytest** suite.

## 3. Technologies Used

- **Backend:** Python 3, Flask 3
- **Forms & CSRF:** Flask-WTF, WTForms, `email-validator`
- **Password Hashing:** Werkzeug `generate_password_hash()` & `check_password_hash()` (`scrypt`)
- **Database:** SQLite3 with foreign keys, WAL mode, and parameterized queries
- **Authentication:** Hardened Flask signed sessions + server-side expiration checks
- **Frontend:** HTML5, CSS3 (Dark Navy/Cyan Glassmorphism), Vanilla JavaScript, Lucide Icons, Chart.js
- **Testing:** Pytest

## 4. Features

- **User Registration:** Full name, username, email, password, confirmation, show/hide toggles, live strength indicator & policy checklist, terms acceptance, and duplicate prevention.
- **Secure Login:** Email/password verification via constant-time Scrypt check, generic error messages, Remember Me (7-day persistent session), rate limiting, and session regeneration.
- **Password Recovery & Rotation:** Non-enumerating Forgot Password flow using 256-bit random tokens stored strictly as SHA-256 hashes with 15-minute expiration and single-use consumption; authenticated Change Password inside the dashboard.
- **User Dashboard:** Personalized welcome banner, account creation date, authentication status, Scrypt security status, Chart.js activity chart, and recent login audit log.
- **Security Center:** Simple-English explanations of hashing vs. encryption, Scrypt, salts, plain-text risks, a visual 5-step registration-to-login diagram, and a live dummy-password Scrypt sandbox.
- **Error Handling & Education:** Dedicated About Project page and styled 404 / 500 error pages that hide internal stack traces.

## 5. System Architecture

```text
secure-authentication-system/
├── app/
│   ├── __init__.py              # Application factory, CSRFProtect, error handlers, hooks
│   ├── config.py                # Development, Testing, Production configurations
│   ├── forms/
│   │   └── auth_forms.py        # Flask-WTF validated forms
│   ├── models/
│   │   ├── database.py          # SQLite schema, WAL mode, FK pragma, transactions
│   │   └── user_model.py        # Parameterized CRUD and audit queries
│   ├── routes/
│   │   ├── main_routes.py       # Landing, Security Center, dummy Scrypt API, About
│   │   ├── auth_routes.py       # Register, Login, POST Logout, Forgot/Reset Password
│   │   └── dashboard_routes.py  # Protected user dashboard and password rotation
│   ├── security/
│   │   ├── hashing.py           # Werkzeug Scrypt hashing & SHA-256 token hashing
│   │   ├── validators.py        # Sanitization, email/username/password strength checks
│   │   ├── rate_limiter.py      # SQLite-backed IP & account rate limiting
│   │   ├── session_manager.py   # Session regeneration, idle/absolute timeouts, decorator
│   │   └── headers.py           # CSP, X-Frame-Options, nosniff, Cache-Control
│   ├── static/
│   │   ├── css/styles.css
│   │   └── js/{main,auth,security_demo,dashboard}.js
│   └── templates/
├── docs/
│   └── PROJECT_REPORT.md        # Detailed university Information Security report
├── instance/                    # Runtime SQLite database (auto-created)
├── tests/                       # Automated pytest functional and security tests
├── .env.example
├── .gitignore
├── requirements.txt
└── run.py
```

## 6. Installation Instructions

1. **Clone or open the project directory:**
   ```bash
   cd secure-authentication-system
   ```

2. **Create and activate a virtual environment:**
   - Windows (PowerShell):
     ```powershell
     py -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
   - macOS / Linux:
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure environment variables (optional for local development):**
   ```bash
   cp .env.example .env
   ```
   For production deployments, set `FLASK_ENV=production`, a strong random `SECRET_KEY` (32+ characters), and `SESSION_COOKIE_SECURE=true` behind HTTPS.

## 7. How to Run the Application

```bash
python run.py
```

Then open your browser at:
- `http://127.0.0.1:5000`

> **Transport Security Note:** The built-in Flask development server runs over plain HTTP for local testing only. Local HTTP does **not** encrypt network traffic. In production, deploy behind a TLS/HTTPS reverse proxy (such as Nginx or Caddy) with a WSGI server (Gunicorn / Waitress) and `SESSION_COOKIE_SECURE=true`.

## 8. Database Structure

SQLite initializes automatically on startup in `instance/auth_system.db` with `PRAGMA foreign_keys = ON`:

- **`users`**: `id` (PK), `full_name`, `username` (UNIQUE NOCASE), `email` (UNIQUE NOCASE), `password_hash`, `hash_algorithm`, `is_active`, `terms_accepted`, `created_at`, `updated_at`, `password_updated_at`, `last_login_at`.
- **`login_activity`**: `id` (PK), `user_id` (FK -> `users.id` ON DELETE CASCADE), `attempted_email` (masked), `status`, `ip_address`, `user_agent`, `failure_reason`, `created_at`.
- **`password_reset_tokens`**: `id` (PK), `user_id` (FK -> `users.id` ON DELETE CASCADE), `token_hash` (UNIQUE SHA-256 digest), `expires_at`, `used_at`, `requested_ip`, `created_at`.
- **`rate_limits`**: `id` (PK), `scope`, `identifier`, `attempt_count`, `window_start`, `locked_until`, `updated_at`.

## 9. Password Hashing Explanation

Every password is processed using:
```python
generate_password_hash(plain_password, method="scrypt", salt_length=16)
```
This produces a self-contained string formatted as:
```text
scrypt:N:r:p$<16-byte-random-salt>$<derived-key-hex>
```
During login, `check_password_hash(stored_hash, candidate_password)` extracts the algorithm parameters and random salt, re-derives the digest, and compares them in constant time. Plain-text passwords are never stored, decrypted, or logged.

## 10. Security Features Implemented

1. Scrypt memory-hard password hashing (`werkzeug.security`)
2. Unique 16-byte cryptographic salt per password
3. Global Flask-WTF CSRF protection (including POST-only logout)
4. Parameterized SQLite queries preventing SQL injection
5. Session regeneration (`session.clear()`) on login and password change
6. Server-side idle (30m) and absolute (8h) session expiration
7. `@login_required` access control and strict per-user data isolation
8. Input validation, sanitization, and password complexity policy
9. SQLite-backed login and reset rate limiting
10. `HttpOnly`, `SameSite=Lax`, and production `Secure` cookie flags
11. Generic non-enumerating authentication error messages
12. Open-redirect validation on `?next=` parameters
13. Security headers (`Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store`)
14. Safe custom 404/500 error pages without stack trace leakage
15. Zero sensitive credentials in logs or database audit tables

## 11. Testing Instructions

Run the automated test suite with:
```bash
pytest -v
```
The test suite executes against an isolated temporary SQLite database per test case and covers registration, duplicate prevention, Scrypt salting, login, rate limiting, CSRF, SQLi resistance, session expiration, cross-user isolation, security headers, and error pages.

## 12. Screenshots

After starting the server (`python run.py`), capture screenshots for your university submission from:
- Landing Page (`/`)
- Registration Page with Password Strength Indicator (`/register`)
- Login Page (`/login`)
- Authenticated User Dashboard (`/dashboard/`)
- Security Center & Scrypt Live Sandbox (`/security-center`)

## 13. Limitations and Future Improvements

- **Local Development HTTP:** Local evaluation uses HTTP on localhost; production requires HTTPS/TLS termination.
- **Email Delivery:** Password reset emails require configuring SMTP credentials in `.env`; without SMTP, reset requests safely create hashed tokens without leaking links in the UI.
- **Future Enhancements:** Add TOTP/WebAuthn multi-factor authentication (MFA), account email verification on signup, and Redis-backed distributed rate limiting for multi-worker deployments.
