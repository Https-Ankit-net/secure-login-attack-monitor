# Security design

Each row is one threat, the control that stops it, where the control lives, and the test in `tests/test_security.py` that proves it.

| Threat | Control | Where in the code | Test that proves it |
|---|---|---|---|
| SQL injection in the login or register form | Parameterized queries only (`?` placeholders); no SQL is ever built from strings | `app/db.py`: `query_one`, `query_all`, `execute`; used in `app/auth.py:login` | `test_sql_injection_does_not_log_in` |
| Stolen database reveals passwords | bcrypt, cost 12, random salt per hash; plaintext never stored or logged | `app/security.py:hash_password`, `check_password` | `test_registration_stores_salted_bcrypt_hash`, `test_production_cost_is_12` |
| Same password gives same hash (rainbow tables) | `bcrypt.gensalt()` makes a fresh salt each time | `app/security.py:hash_password` | `test_registration_stores_salted_bcrypt_hash` |
| Weak or common passwords | 12+ characters, not in the 1,000-most-common list, not containing the username, at most 72 bytes | `app/security.py:password_problem` | `test_weak_and_common_passwords_rejected` |
| Username enumeration | One generic error for unknown user and wrong password; a dummy bcrypt check for unknown users so timing matches | `app/auth.py:login`, `app/security.py:dummy_hash` | `test_unknown_user_and_wrong_password_same_message` |
| Online brute force against one account | 5 bad passwords in 15 minutes lock the account for 15 minutes | `app/security.py:record_failure_and_maybe_lock`, `is_locked` | `test_lockout_after_five_failures_and_expiry` |
| Lockout of a real user | Admin can unlock from the monitor (POST + CSRF) | `app/monitor.py:unlock`, `app/security.py:unlock_user` | `test_admin_can_unlock` |
| Flood of guesses from one machine | More than 20 attempts per IP in 10 minutes gets HTTP 429 | `app/security.py:ip_rate_limited`, called first in `app/auth.py:login` | `test_ip_rate_limit_returns_429` |
| Spoofed client IP | Only `request.remote_addr` is used; `X-Forwarded-For` is ignored | `app/security.py:client_ip` | covered by `test_ip_rate_limit_returns_429` (limit is per real address) |
| Cross-site request forgery | Secret token per session on every form, checked with `hmac.compare_digest` on every POST; logout is POST | `app/security.py:csrf_protect`, called in `app/__init__.py:idle_timeout_and_csrf` | `test_post_without_csrf_token_is_400` |
| Session fixation | Session cleared and rebuilt (new `sid` and CSRF token) at login | `app/auth.py:login` (step 5) | `test_session_reissued_and_cookie_flags` |
| Cookie theft by script | `HttpOnly`; `SameSite=Lax`; `Secure` when `SESSION_COOKIE_SECURE=1` | `app/__init__.py:create_app` | `test_session_reissued_and_cookie_flags` |
| Unattended logged-in browser | 30-minute idle timeout | `app/__init__.py:idle_timeout_and_csrf` | `test_idle_timeout` |
| Privilege escalation at sign-up | No role field on the form; admins only from the `create-admin` CLI | `app/auth.py:register`, `app/cli.py:create_admin` | `test_registration_stores_salted_bcrypt_hash` (checks role is `user`) |
| Normal user opening admin pages | `admin_required` checks the role in the database, 403 otherwise; `login_required` sends anonymous users to login | `app/security.py:admin_required`, `login_required` | `test_user_gets_403_and_anonymous_is_redirected` |
| Seeing another user's data (IDOR) | Profile query uses the user id from the signed session, never from the URL | `app/auth.py:profile` | `test_profile_shows_only_own_attempts` |
| Stored XSS through a username | Jinja2 autoescaping; CSP `default-src 'self'` blocks inline scripts as a second layer | templates; `app/__init__.py:security_headers` | `test_xss_username_is_escaped_on_monitor` |
| Clickjacking, MIME sniffing, referrer leaks | `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: same-origin` | `app/__init__.py:security_headers` | `test_security_headers_present` |
| Attacks go unnoticed | Every attempt logged with UTC time, username, IP, browser, result and reason | `app/security.py:log_attempt` | `test_attempts_are_logged_with_reason` |
| Brute force from one IP | Rule: 10+ failures from one IP within 10 minutes | `app/monitor.py:find_brute_force` | `test_detection_rules_fire_on_attacks`, `test_detection_rules_quiet_on_normal_data` |
| Password spraying | Rule: one IP failing against 5+ different usernames within 10 minutes | `app/monitor.py:find_spraying` | same two tests |
| The demo tool used against someone else | Simulator refuses any host except `127.0.0.1` and `localhost` | `scripts/simulate_attack.py:check_target` | `test_simulator_refuses_non_localhost` |
| Secret key leaked through git | `SECRET_KEY` read from a gitignored `.env`; app refuses to start without one | `app/__init__.py:create_app`, `.gitignore` | checked by hand before every commit |

## Defence in depth for login

A single login request passes these checks in order:

1. CSRF token valid? If not: 400, logged as `csrf_failure`.
2. This IP under 20 attempts in 10 minutes? If not: 429, logged as `rate_limited`.
3. Input sane (not empty, not huge)? If not: generic error, logged as `invalid_input`.
4. User exists? If not: dummy bcrypt check, generic error, logged as `unknown_user`.
5. Account locked? If so: neutral lock message, logged as `locked`.
6. Password right? If not: generic error, logged as `bad_password`, and maybe lock.
7. Success: new session, logged as `ok`.
