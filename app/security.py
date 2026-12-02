"""Security building blocks: time, CSRF, password policy, hashing,
role decorators, per-IP rate limit and account lockout."""
import hmac
import re
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import bcrypt
from flask import abort, current_app, flash, redirect, request, session, url_for

from .db import execute, query_one

# ---------------------------------------------------------------- settings
MAX_FAILURES = 5                       # bad passwords before the account locks
FAILURE_WINDOW = timedelta(minutes=15)  # ... counted within this window
LOCK_TIME = timedelta(minutes=15)       # how long the lock lasts
IP_LIMIT = 20                           # login attempts allowed per IP ...
IP_WINDOW = timedelta(minutes=10)       # ... in this window, then HTTP 429
MIN_PASSWORD = 12
MAX_PASSWORD_BYTES = 72  # bcrypt only uses the first 72 bytes, so refuse longer
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")

# ---------------------------------------------------------------- time
TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"  # fixed width, so text order = time order


def now():
    """Current UTC time from the configurable clock (tests replace it)."""
    return current_app.config["CLOCK"]()


def to_ts(dt):
    return dt.astimezone(timezone.utc).strftime(TS_FORMAT)


def parse_ts(text):
    try:
        return datetime.strptime(text, TS_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------- CSRF
def csrf_protect():
    """Reject any POST whose form token doesn't match the one in the session.

    An attacker's site can make the browser send a POST to us, but it can't
    read our pages, so it can't know the secret token. compare_digest takes
    the same time whether the first or the last character differs.
    """
    if request.method != "POST":
        return
    sent = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")
    if not sent or not expected or not hmac.compare_digest(sent, expected):
        if request.endpoint == "auth.login":
            log_attempt(request.form.get("username", ""), None, False, "csrf_failure")
        abort(400)


# ---------------------------------------------------------------- passwords
_common = None


def common_passwords():
    global _common
    if _common is None:
        path = Path(__file__).parent / "data" / "common-passwords.txt"
        _common = {line.strip().lower() for line in path.read_text().splitlines() if line.strip()}
    return _common


def password_problem(password, username=""):
    """Return a reason the password is not allowed, or None if it's fine."""
    if len(password) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        return f"Password must be at most {MAX_PASSWORD_BYTES} bytes."
    if password.lower() in common_passwords():
        return "That password is on a list of very common passwords. Choose another."
    if username and username.lower() in password.lower():
        return "Password must not contain your username."
    return None


def hash_password(password):
    # gensalt() makes a new random 16-byte salt every time, so two users with the
    # same password get different hashes. The salt and cost are stored inside it:
    # $2b$12$<22-char salt><31-char hash>
    salt = bcrypt.gensalt(rounds=current_app.config["BCRYPT_ROUNDS"])
    return bcrypt.hashpw(password.encode(), salt).decode()


def check_password(password, password_hash):
    return bcrypt.checkpw(password.encode(), password_hash.encode())


_dummy = {}


def dummy_hash():
    """A real bcrypt hash of a random word, used when the username doesn't exist,
    so a login for a missing user takes as long as one for a real user."""
    rounds = current_app.config["BCRYPT_ROUNDS"]
    if rounds not in _dummy:
        _dummy[rounds] = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt(rounds)).decode()
    return _dummy[rounds]


# ---------------------------------------------------------------- roles
def login_required(view):
    """Authentication: are you logged in at all? If not, go to the login page."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    """Authorization: you're logged in, but are you allowed here? Non-admins get 403."""
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        # Check the role in the database, not only the cookie, so a demoted
        # admin loses access at once.
        row = query_one("SELECT role FROM users WHERE id = ?", (session["user_id"],))
        if row is None or row["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------- audit log
def client_ip():
    # remote_addr is the address that actually connected. We don't trust the
    # X-Forwarded-For header, because any client can type whatever it likes there.
    return request.remote_addr or "unknown"


def log_attempt(username, user_id, success, reason):
    execute(
        "INSERT INTO login_attempts (ts, username, user_id, ip, user_agent, success, reason)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (to_ts(now()), (username or "")[:100], user_id, client_ip(),
         request.headers.get("User-Agent", "")[:200], 1 if success else 0, reason),
    )


# ---------------------------------------------------------------- rate limit
def ip_rate_limited(ip):
    """True when this IP already made IP_LIMIT attempts in the last IP_WINDOW.

    Rows that were themselves refused with 429 are not counted, so the window
    drains and a real user behind that IP gets back in after 10 quiet minutes.
    """
    since = to_ts(now() - IP_WINDOW)
    row = query_one(
        "SELECT COUNT(*) AS n FROM login_attempts"
        " WHERE ip = ? AND ts > ? AND reason != 'rate_limited'",
        (ip, since),
    )
    return row["n"] >= IP_LIMIT


# ---------------------------------------------------------------- lockout
def is_locked(user):
    until = parse_ts(user["locked_until"] or "")
    return until is not None and until > now()


def record_failure_and_maybe_lock(user):
    """After a bad password: lock the account if it has MAX_FAILURES recent failures."""
    since = max(to_ts(now() - FAILURE_WINDOW), user["failures_reset_at"])
    row = query_one(
        "SELECT COUNT(*) AS n FROM login_attempts"
        " WHERE user_id = ? AND reason = 'bad_password' AND ts > ?",
        (user["id"], since),
    )
    if row["n"] >= MAX_FAILURES:
        execute(
            "UPDATE users SET locked_until = ?, failures_reset_at = ? WHERE id = ?",
            (to_ts(now() + LOCK_TIME), to_ts(now()), user["id"]),
        )
        return True
    return False


def unlock_user(user_id):
    execute(
        "UPDATE users SET locked_until = NULL, failures_reset_at = ? WHERE id = ?",
        (to_ts(now()), user_id),
    )
