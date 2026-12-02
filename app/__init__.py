"""SecureLogin Monitor: app factory, config, security headers and idle timeout."""
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, flash, redirect, render_template, session, url_for

from . import db
from .security import csrf_protect, now, parse_ts, to_ts

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def load_dotenv(path):
    """Tiny .env reader (KEY=value lines), so we need no extra library.

    Values already in the real environment win over the file.
    """
    if not path.exists():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def create_app(test_config=None):
    app = Flask(__name__)
    if test_config is None:
        load_dotenv(PROJECT_ROOT / ".env")

    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        DATABASE=os.environ.get("DATABASE_PATH", str(PROJECT_ROOT / "instance" / "securelogin.db")),
        BCRYPT_ROUNDS=int(os.environ.get("BCRYPT_ROUNDS", "12")),
        # Cookie flags. HttpOnly: JavaScript cannot read the cookie (limits XSS damage).
        # SameSite=Lax: the browser does not send it on cross-site POSTs (helps vs CSRF).
        # Secure: only sent over HTTPS. Turn on in production with SESSION_COOKIE_SECURE=1.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
        SESSION_COOKIE_NAME="slm_session",
        IDLE_TIMEOUT=timedelta(minutes=30),
        # The clock is a setting so tests can move time forward without sleep().
        CLOCK=lambda: datetime.now(timezone.utc),
    )
    if test_config:
        app.config.update(test_config)

    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY is not set. Run scripts/setup.sh or copy .env.example to .env.")

    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    db.init_app(app)

    from . import auth, cli, monitor
    app.register_blueprint(auth.bp)
    app.register_blueprint(monitor.bp)
    cli.register(app)

    @app.before_request
    def idle_timeout_and_csrf():
        # 1) Idle timeout: a logged-in session unused for 30 minutes is ended.
        if "user_id" in session:
            last_seen = parse_ts(session.get("last_seen", ""))
            if last_seen is None or now() - last_seen > app.config["IDLE_TIMEOUT"]:
                session.clear()
                flash("Your session timed out. Please log in again.")
                return redirect(url_for("auth.login"))
            session["last_seen"] = to_ts(now())
        # 2) Every form gets a CSRF token; every POST must send it back.
        session.setdefault("csrf_token", secrets.token_urlsafe(32))
        csrf_protect()

    @app.after_request
    def security_headers(response):
        # Only load scripts, styles and images from our own origin (blocks injected
        # inline <script>, a second line of defence after escaping).
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
        )
        response.headers["X-Frame-Options"] = "DENY"  # no clickjacking in an <iframe>
        response.headers["X-Content-Type-Options"] = "nosniff"  # no MIME guessing
        response.headers["Referrer-Policy"] = "same-origin"  # no URL leaks to other sites
        if "user_id" in session:
            response.headers["Cache-Control"] = "no-store"  # private pages not cached
        return response

    @app.context_processor
    def inject_user():
        return {
            "current_user": session.get("username"),
            "current_role": session.get("role"),
            "csrf_token": session.get("csrf_token", ""),
        }

    for code, title in [(400, "Bad request"), (403, "Forbidden"), (404, "Not found"),
                        (429, "Too many requests"), (500, "Server error")]:
        app.register_error_handler(
            code, lambda e, c=code, t=title: (render_template("error.html", code=c, title=t), c)
        )

    return app
