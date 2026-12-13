# University Information Security Project Report

**Project Title:** Secure Authentication System – Login & Registration with Hashed Passwords (AegisAuth)  
**Course:** Information Security  
**Technology Stack:** Python 3, Flask 3, SQLite3, Flask-WTF, Werkzeug Scrypt, HTML5/CSS3/JavaScript, Pytest

---

## 1. Introduction

User authentication is the primary security perimeter for almost every modern web application. Whenever a user registers for an online service or signs in to view private account records, the system must verify their identity without exposing their credentials to database leaks, network attackers, or automated guessing tools.

**AegisAuth** is a complete, modular web authentication system developed in Python Flask. It implements industry-recommended credential storage using the **Scrypt** key derivation function with unique per-user cryptographic salts, paired with layered web security controls including Cross-Site Request Forgery (CSRF) protection, parameterized SQL queries, login rate limiting, hardened session cookies, and an interactive **Security Center** for academic demonstration.

---

## 2. Problem Statement

Many introductory web applications and legacy platforms suffer from critical authentication flaws:
1. Storing passwords in **plain text** or using reversible encryption.
2. Hashing passwords with fast general-purpose digests (**MD5** or **SHA-1**) without unique salts, enabling GPU brute-force cracking and rainbow table lookups.
3. Missing **CSRF tokens**, allowing forged state-changing requests (including forced logout or password modification).
4. Constructing SQL queries via string concatenation, creating **SQL injection** vulnerabilities.
5. Returning specific login error messages (e.g., *"Email not found"* vs. *"Wrong password"*), enabling **account enumeration**.
6. Failing to regenerate session identifiers upon login, leaving applications vulnerable to **session fixation**.

This project resolves each of these weaknesses in a single cohesive, testable application.

---

## 3. Project Objectives

- Design and build a modular Flask authentication system following separation of concerns (routes, models, forms, security utilities, templates, static assets, and tests).
- Store all user passwords exclusively as salted **Scrypt** hashes via Werkzeug (`generate_password_hash` and `check_password_hash`).
- Prevent duplicate registrations, enforce strong password policies, and sanitize user inputs.
- Protect authentication endpoints against brute-force attacks using database-backed rate limiting.
- Safeguard authenticated sessions with session regeneration, `HttpOnly` and `SameSite=Lax` cookies, server-side idle/absolute timeouts, and strict per-user authorization.
- Deliver an educational **Security Center** with clear explanations, a visual authentication workflow diagram, and a safe dummy-password Scrypt demonstration.
- Validate all functional and security behaviors using an automated **pytest** suite.

---

## 4. Literature and Security Concepts

### 4.1 One-Way Password Hashing vs. Encryption
- **Encryption** (e.g., AES, RSA) is a two-way reversible transformation controlled by a cryptographic key. It is designed to recover original plaintext later. Storing passwords with encryption is risky because anyone who compromises the decryption key can decrypt every user's password.
- **Password Hashing** is a one-way mathematical transformation. Verification works by hashing the candidate login input using the stored salt and parameters, then comparing digests in constant time. The original password is never recovered.

### 4.2 Cryptographic Salts
A **salt** is a unique, cryptographically random value prepended/mixed into each password before hashing. Unique salts ensure:
- Identical passwords held by two different users produce completely different hashes.
- Precomputed **rainbow tables** cannot crack salted hashes in bulk; an attacker must perform an independent computation per user.

### 4.3 Scrypt Key Derivation Function (RFC 7914)
Fast hashes such as MD5, SHA-1, and raw SHA-256 were engineered for speed and integrity checks, allowing modern GPUs to test billions of guesses per second. **Scrypt** (Percival, 2009; RFC 7914) is a **memory-hard** Password-Based Key Derivation Function (KDF) parameterized by CPU/memory cost ($N$), block size ($r$), and parallelization ($p$). By requiring substantial RAM per evaluation, Scrypt drastically increases the hardware cost of ASIC and GPU cracking attacks.

### 4.4 OWASP Authentication & Session Controls
Following OWASP Authentication and Session Management Cheat Sheets, secure systems must:
- Return generic authentication failures (`"Invalid email or password."`) and equalize verification timing.
- Regenerate session state upon privilege escalation (sign-in and password change).
- Enforce CSRF protection on all state-changing routes (including logout).
- Use `HttpOnly`, `SameSite`, and (over HTTPS) `Secure` cookie attributes.

---

## 5. System Requirements

### 5.1 Functional Requirements
- **FR-1:** Users can register with full name, unique username, unique email, strong password, password confirmation, and terms acceptance.
- **FR-2:** Users can sign in with email and password, optionally enabling 7-day Remember Me persistence.
- **FR-3:** Authenticated users can view their personal dashboard, account metadata, recent login activity, activity chart, and rotate their password.
- **FR-4:** Users can request a password reset (processed non-enumeratingly using hashed single-use tokens).
- **FR-5:** Visitors can access the Security Center educational guide and test dummy strings in the interactive Scrypt playground.

### 5.2 Non-Functional & Security Requirements
- **NFR-1:** Zero plain-text passwords in SQLite, server logs, or UI responses.
- **NFR-2:** CSRF enforcement on all POST endpoints.
- **NFR-3:** Parameterized SQLite queries across 100% of database interactions.
- **NFR-4:** Responsive UI usable across desktop, tablet, and mobile viewports.
- **NFR-5:** Automated pytest verification covering functional and adversarial test cases.

---

## 6. System Architecture

The application uses Flask's **Application Factory** pattern (`create_app()`) and separates responsibilities across five layers:

```text
[ Browser / Client ]
        │  HTTPS (Production) / HTTP (Local Dev)
        ▼
[ Security Headers & CSRF Layer ]  ──▶ CSP, X-Frame-Options, nosniff, Flask-WTF CSRFProtect
        │
        ▼
[ Blueprint Route Controllers ]    ──▶ main_bp, auth_bp, dashboard_bp
        │
        ├──▶ [ Security Utilities ] ──▶ hashing.py (Scrypt), validators.py, rate_limiter.py, session_manager.py
        │
        └──▶ [ Parameterized DAL ]  ──▶ user_model.py + database.py (SQLite3 + FK + WAL)
```

---

## 7. Database Design

SQLite is initialized in `instance/auth_system.db` with `PRAGMA foreign_keys = ON` and `WAL` journaling.

| Table | Purpose | Key Columns & Constraints |
|---|---|---|
| `users` | User identity & credentials | `id` (PK), `username` (`UNIQUE COLLATE NOCASE`), `email` (`UNIQUE COLLATE NOCASE`), `password_hash` (Scrypt), `hash_algorithm`, `created_at`, `password_updated_at`, `last_login_at` |
| `login_activity` | Security audit history | `id` (PK), `user_id` (FK -> `users.id ON DELETE CASCADE`), `attempted_email` (masked), `status` (`CHECK` constraint), `ip_address`, `user_agent`, `created_at` |
| `password_reset_tokens` | Single-use recovery tokens | `id` (PK), `user_id` (FK -> `users.id ON DELETE CASCADE`), `token_hash` (`UNIQUE` SHA-256), `expires_at`, `used_at`, `created_at` |
| `rate_limits` | Brute-force throttling | `id` (PK), `scope`, `identifier`, `attempt_count`, `window_start`, `locked_until`, `UNIQUE(scope, identifier)` |

---

## 8. Implementation Details

### 8.1 Password Hashing (`app/security/hashing.py`)
Passwords are hashed explicitly with Werkzeug's Scrypt implementation and a 16-byte cryptographic salt:
```python
generate_password_hash(plain_password, method="scrypt", salt_length=16)
```
Verification uses `check_password_hash(stored_hash, candidate_password)`. When authenticating an unknown email, the login route still executes `verify_password()` against a dummy Scrypt hash to mitigate timing side-channel account enumeration.

### 8.2 Session Management (`app/security/session_manager.py`)
Upon successful authentication or password update, `session.clear()` removes any pre-existing session state and writes a fresh cryptographic `session_nonce`, `user_id`, `authenticated_at`, and `last_active_at`. Every request validates both an idle timeout (30 minutes default) and an absolute lifetime (8 hours default, or 7 days when Remember Me is selected), plus invalidates older sessions whenever `password_updated_at` is newer than the session's `authenticated_at_iso`.

### 8.3 Rate Limiting (`app/security/rate_limiter.py`)
Failed login attempts are tracked persistently in SQLite across both normalized email (`5` attempts per `15`-minute window) and client IP (`10` attempts). Exceeding the threshold locks subsequent attempts with HTTP `429 Too Many Requests` for 15 minutes and logs a `locked` audit entry without storing passwords.

---

## 9. Security Mechanisms Summary

1. **Werkzeug Scrypt Hashing** with memory-hard KDF parameters.
2. **Unique 16-Byte Random Salt** per password.
3. **Flask-WTF CSRF Protection** across registration, login, password reset, dashboard rotation, JSON demo API, and POST-only logout.
4. **Parameterized SQLite Queries** eliminating SQL injection.
5. **Session Fixation Defense** via `session.clear()` regeneration.
6. **Server-Side Idle & Absolute Session Expiration** plus password-change session invalidation.
7. **Authorization Guard (`@login_required`)** and strict per-user SQL scoping (`WHERE user_id = ?`).
8. **Input Sanitization & Complexity Policy** (length, upper/lower/digit/special, common-password rejection).
9. **Login & Reset Rate Limiting** persisted in SQLite.
10. **Hardened Cookies** (`HttpOnly`, `SameSite=Lax`, production `Secure`).
11. **Generic Authentication Errors** & timing equalization.
12. **Open-Redirect Protection** on `?next=` parameters.
13. **Security Response Headers** (`CSP`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cache-Control: no-store`).
14. **Safe Error Pages** (`404`, `500`) hiding stack traces.
15. **Production Secret Enforcement** (`ProductionConfig` rejects missing/placeholder `SECRET_KEY`).

---

## 10. Test Cases and Results

All tests were executed using **pytest** against an isolated temporary SQLite database per test case.

| Test Suite | Scope Verified | Outcome |
|---|---|---|
| `tests/test_registration.py` | Valid registration, duplicate email/username rejection, invalid email, weak password, mismatch, missing terms | Passed |
| `tests/test_hashing.py` | Scrypt prefix (`scrypt:`), non-MD5/SHA-1, unique salts for identical passwords, constant-time verification, DB hash-only storage, SHA-256 reset token hashing | Passed |
| `tests/test_authentication.py` | Valid login, generic invalid credentials, session regeneration, unauthorized dashboard blocking, POST logout revocation, idle & absolute expiry, Remember Me, password rotation | Passed |
| `tests/test_security.py` | CSRF enforcement (HTTP 400), SQLi payloads, rate-limit lockout (HTTP 429), cross-user isolation, security headers & cookie flags, open-redirect guard, reset token expiry & single-use | Passed |
| `tests/test_pages_and_errors.py` | Public pages HTTP 200, viewport responsiveness meta tag, Security Center dummy Scrypt API, 404 & safe 500 error pages | Passed |

---

## 11. Conclusion

**AegisAuth** fulfills all architectural, functional, and cryptographic security goals for a university Information Security project. By pairing **Werkzeug Scrypt** salted hashing with CSRF protection, parameterized SQLite persistence, rate limiting, and verified session lifecycles, the system establishes strong defense-in-depth against common credential attacks.

> **Deployment Reminder:** Local development runs on HTTP (`127.0.0.1`) for demonstration convenience and does not encrypt network traffic; production deployment requires HTTPS/TLS termination with `SESSION_COOKIE_SECURE=true`.

---

## 12. References

1. Percival, C. (2009). *Stronger Key Derivation via Sequential Memory-Hard Functions (scrypt)*. BSDCan / IETF RFC 7914.
2. OWASP Foundation. *Password Storage Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
3. OWASP Foundation. *Authentication Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html
4. OWASP Foundation. *Session Management Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
5. Pallets Projects. *Werkzeug Security Utilities (`werkzeug.security`)*. https://werkzeug.palletsprojects.com/
6. Pallets Projects. *Flask Security Considerations*. https://flask.palletsprojects.com/
