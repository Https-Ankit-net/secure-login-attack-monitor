"""Register, login, logout and the user's own profile page."""
import secrets
import sqlite3

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for

from .db import execute, query_all, query_one
from .security import (USERNAME_RE, check_password, client_ip, dummy_hash, hash_password,
                       ip_rate_limited, is_locked, log_attempt, login_required, now,
                       password_problem, record_failure_and_maybe_lock, to_ts)

bp = Blueprint("auth", __name__)

GENERIC_ERROR = "Invalid username or password."
LOCKED_MESSAGE = "Too many failed attempts. This account is temporarily locked. Try again later."


def create_user(username, password, role="user"):
    """Insert a user. Returns the new id, or None if the name is taken."""
    try:
        cur = execute(
            "INSERT INTO users (username, password_hash, role, failures_reset_at, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (username, hash_password(password), role, to_ts(now()), to_ts(now())),
        )
        return cur.lastrowid
    except sqlite3.IntegrityError:  # UNIQUE constraint: name already used
        return None


@bp.route("/")
def index():
    return redirect(url_for("auth.profile" if "user_id" in session else "auth.login"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if not USERNAME_RE.match(username):
            error = "Username must be 3 to 30 letters, digits or underscores."
        elif password != confirm:
            error = "The two passwords don't match."
        else:
            error = password_problem(password, username)
        if error is None:
            # Role is always 'user' here. There is no form field for it, so
            # nobody can sign themselves up as an admin.
            if create_user(username, password) is None:
                error = "That username is taken."
            else:
                flash("Account created. You can log in now.")
                return redirect(url_for("auth.login"))
    return render_template("register.html", error=error), (400 if error else 200)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    # Step 1: too many attempts from this IP? Refuse before doing any work.
    if ip_rate_limited(client_ip()):
        log_attempt(username, None, False, "rate_limited")
        abort(429)

    if not username or not password or len(username) > 100 or len(password.encode()) > 72:
        log_attempt(username, None, False, "invalid_input")
        return render_template("login.html", error=GENERIC_ERROR, username=username), 401

    # Step 2: look the user up. The ? placeholder keeps the input as data.
    user = query_one("SELECT * FROM users WHERE username = ?", (username,))

    if user is None:
        # Spend the same bcrypt time as for a real user, then fail with the
        # same message, so an attacker can't tell which usernames exist.
        check_password(password, dummy_hash())
        log_attempt(username, None, False, "unknown_user")
        return render_template("login.html", error=GENERIC_ERROR, username=username), 401

    # Step 3: is the account locked? Don't even check the password.
    if is_locked(user):
        log_attempt(username, user["id"], False, "locked")
        return render_template("login.html", error=LOCKED_MESSAGE, username=username), 401

    # Step 4: check the password against the stored bcrypt hash.
    if not check_password(password, user["password_hash"]):
        log_attempt(username, user["id"], False, "bad_password")
        if record_failure_and_maybe_lock(user):
            return render_template("login.html", error=LOCKED_MESSAGE, username=username), 401
        return render_template("login.html", error=GENERIC_ERROR, username=username), 401

    # Step 5: success. Throw away the old session and start a new one, so a
    # session id planted before login (session fixation) is useless.
    log_attempt(username, user["id"], True, "ok")
    execute("UPDATE users SET failures_reset_at = ? WHERE id = ?", (to_ts(now()), user["id"]))
    session.clear()
    session["sid"] = secrets.token_urlsafe(16)
    session["csrf_token"] = secrets.token_urlsafe(32)
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    session["last_seen"] = to_ts(now())
    return redirect(url_for("monitor.dashboard" if user["role"] == "admin" else "auth.profile"))


@bp.route("/logout", methods=["POST"])  # POST + CSRF, so another site can't log you out
def logout():
    session.clear()
    flash("You have been logged out.")
    return redirect(url_for("auth.login"))


@bp.route("/profile")
@login_required
def profile():
    # The user id comes from the signed session, never from the URL or a form,
    # so there is no way to ask for someone else's attempts.
    attempts = query_all(
        "SELECT ts, ip, user_agent, success, reason FROM login_attempts"
        " WHERE user_id = ? ORDER BY ts DESC LIMIT 5",
        (session["user_id"],),
    )
    return render_template("profile.html", attempts=attempts)
