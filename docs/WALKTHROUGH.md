# Walkthrough

A file-by-file tour in plain English, then two stories: what happens when someone logs in, and how the brute-force rule decides.

## The files

**`wsgi.py`** is the front door for gunicorn, the web server. It calls `create_app()` and hands the app over.

**`app/__init__.py`** builds the app.
- `load_dotenv` reads `.env` (like `SECRET_KEY=...`) into environment variables.
- `create_app` sets the config: the secret key, the database path, bcrypt cost, cookie flags, a 30-minute idle timeout and a clock. It refuses to start without a secret key.
- `idle_timeout_and_csrf` runs before every request. If you're logged in but were idle for 30 minutes, it logs you out. Then it makes sure you have a CSRF token and, on a POST, checks it.
- `security_headers` runs after every request and adds the four security headers.
- The error pages for 400, 403, 404, 429 and 500 are registered here.

**`schema.sql`** defines two tables. `users` holds the username, the bcrypt hash, the role, and the lock fields. `login_attempts` is the audit log: one row per attempt.

**`app/db.py`** opens one SQLite connection per request and closes it after. `query_one`, `query_all` and `execute` are tiny helpers. They always take the SQL and the values separately: `query_one("SELECT * FROM users WHERE username = ?", (username,))`. That separation is the whole SQL-injection defence.

**`app/security.py`** holds the security pieces, each small enough to explain:
- `now`, `to_ts`, `parse_ts`: time in UTC, stored as fixed-width text so sorting text sorts time.
- `csrf_protect`: compares the form's token with the session's token using `hmac.compare_digest`. Wrong or missing means 400.
- `password_problem`: the password rules.
- `hash_password` and `check_password`: bcrypt. `gensalt(12)` makes a fresh random salt, and the result looks like `$2b$12$` + 22 characters of salt + 31 of hash. The salt is stored inside the hash, so there's no separate salt column.
- `dummy_hash`: a real bcrypt hash used when a username doesn't exist, so the timing stays the same.
- `login_required` (authentication: are you logged in?) and `admin_required` (authorization: are you allowed?).
- `client_ip`, `log_attempt`: the audit log.
- `ip_rate_limited`: the 20-per-10-minutes rule per IP.
- `is_locked`, `record_failure_and_maybe_lock`, `unlock_user`: account lockout.

**`app/auth.py`** has the pages a normal user sees: register, login, logout (POST only) and profile. `create_user` inserts a user; a duplicate name hits the database's UNIQUE rule and returns `None`.

**`app/monitor.py`** is the admin's attack monitor. `find_brute_force` and `find_spraying` are the detection rules. `dashboard` gathers the last 24 hours and renders the page. `unlock` clears a lock.

**`app/cli.py`** adds `flask --app app create-admin` and `create-user`. This is the only way to make an admin.

**`app/templates/`** are the HTML pages. Jinja2 escapes every `{{ value }}` automatically, so a username of `<script>` is shown as text. Every form carries `<input type="hidden" name="csrf_token">`.

**`app/static/style.css`** is the only stylesheet. No JavaScript is used anywhere.

**`scripts/simulate_attack.py`** fakes three attacks against your own machine so the monitor has something to show. `check_target` refuses anything but 127.0.0.1 and localhost.

**`scripts/setup.sh`**, **`scripts/demo_accounts.sh`** and **`scripts/screenshots.py`** set things up, make the demo logins, and take the README pictures.

**`tests/`** has one test per security promise. `conftest.py` makes a fresh app and database for every test and a fake clock, so the lockout test can jump 16 minutes ahead without waiting.

## What happens, step by step, when someone logs in

1. The browser loads `/login`. Before the page is built, the app gives the session a random CSRF token. The page puts it in a hidden form field. The session cookie comes back marked HttpOnly and SameSite=Lax.
2. The user submits the form. The browser sends a POST with the username, password, CSRF token and cookie.
3. `idle_timeout_and_csrf` runs first. It compares the token in the form with the one in the session. A forged request from another website can't know the token, so it fails here with 400.
4. `login` asks `ip_rate_limited`: has this IP made 20 attempts in the last 10 minutes? If yes, log it and answer 429.
5. It looks the user up with a parameterized query. If someone typed `' OR '1'='1`, SQLite searches for a user literally named `' OR '1'='1`, finds nobody, and that's that.
6. No such user? Run bcrypt against the dummy hash anyway (so the reply takes as long as for a real user), log `unknown_user`, and show "Invalid username or password."
7. Account locked? Log `locked` and show the neutral lock message, without checking the password.
8. Check the password with bcrypt. bcrypt reads the salt and cost from the stored hash, hashes what was typed the same way, and compares. Wrong? Log `bad_password`, count this account's recent bad passwords, lock it if that's 5, and show the generic message.
9. Right? Log `ok`, reset the failure counter, then **clear the whole session** and build a new one: new random session id, new CSRF token, user id, role and "last seen" time. Anything planted in the old session is gone. Admins go to the monitor, users to their profile.
10. On every later request, the idle check updates "last seen". After 30 quiet minutes the session is cleared.

## How the brute-force rule decides

`find_brute_force` gets every attempt from the last 24 hours.

1. Keep only the failures and group them by IP.
2. For each IP, sort its failures by time.
3. Slide a 10-minute window along them. For each failure, look back: how many failures from this IP happened in the 10 minutes ending here? (Two pointers: `end` walks forward, `start` moves up whenever the oldest failure is more than 10 minutes before `end`.)
4. If any window holds 10 or more failures, flag the IP, and remember the busiest window's count and its first and last time.

Example: 127.0.0.2 failed 12 times between 20:32:33 and 20:32:34. The window ending at the 12th failure holds all 12, which is at least 10, so it's flagged as "12 failures".

Normal use stays quiet: 9 typos spread over an hour never put 10 failures in one window.

**Spraying** uses the same windows but counts different usernames instead of failures. 5 or more different names failing from one IP within 10 minutes is flagged. That catches the attacker who tries "Winter2026!!" once on many accounts to stay under each account's lockout limit.
