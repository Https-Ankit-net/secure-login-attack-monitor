"""Admin-only attack monitor: detection rules, dashboard and unlock."""
from datetime import timedelta

from flask import Blueprint, flash, redirect, render_template, url_for

from .db import query_all, query_one
from .security import admin_required, now, parse_ts, to_ts, unlock_user

bp = Blueprint("monitor", __name__, url_prefix="/monitor")

RULE_WINDOW = timedelta(minutes=10)
BRUTE_FORCE_FAILURES = 10   # failures from one IP inside the window
SPRAY_USERNAMES = 5         # different usernames failed from one IP inside the window


def _sliding_windows(attempts):
    """Group failures by IP and yield (ip, rows-inside-one-window) for every
    10-minute window that starts at one of that IP's failures."""
    by_ip = {}
    for a in attempts:
        if not a["success"]:
            by_ip.setdefault(a["ip"], []).append(a)
    for ip, rows in by_ip.items():
        rows.sort(key=lambda r: r["ts"])
        times = [parse_ts(r["ts"]) for r in rows]
        start = 0
        for end in range(len(rows)):
            while times[end] - times[start] > RULE_WINDOW:
                start += 1  # drop failures older than 10 minutes before this one
            yield ip, rows[start:end + 1]


def find_brute_force(attempts):
    """Brute force: one IP failing 10 or more times within 10 minutes.
    Returns {ip: {"count", "first", "last"}} using the busiest window."""
    found = {}
    for ip, window in _sliding_windows(attempts):
        if len(window) >= BRUTE_FORCE_FAILURES and len(window) > found.get(ip, {}).get("count", 0):
            found[ip] = {"count": len(window), "first": window[0]["ts"], "last": window[-1]["ts"]}
    return found


def find_spraying(attempts):
    """Password spraying: one IP failing against 5 or more different usernames
    within 10 minutes (few guesses per account, so lockout never triggers)."""
    found = {}
    for ip, window in _sliding_windows(attempts):
        names = sorted({r["username"].lower() for r in window})
        if len(names) >= SPRAY_USERNAMES and len(names) > len(found.get(ip, {}).get("usernames", [])):
            found[ip] = {"usernames": names, "first": window[0]["ts"], "last": window[-1]["ts"]}
    return found


@bp.route("/")
@admin_required
def dashboard():
    since = to_ts(now() - timedelta(hours=24))
    attempts = query_all(
        "SELECT ts, username, ip, success, reason FROM login_attempts WHERE ts > ?", (since,)
    )
    brute = find_brute_force(attempts)
    spray = find_spraying(attempts)
    locked = query_all(
        "SELECT id, username, locked_until FROM users WHERE locked_until > ? ORDER BY username",
        (to_ts(now()),),
    )
    summary = {
        "attempts": len(attempts),
        "failures": sum(1 for a in attempts if not a["success"]),
        "locked": len(locked),
        "suspicious_ips": len(set(brute) | set(spray)),
    }
    recent = query_all(
        "SELECT ts, username, ip, user_agent, success, reason FROM login_attempts"
        " ORDER BY ts DESC, id DESC LIMIT 50"
    )
    return render_template("monitor.html", summary=summary, brute=brute, spray=spray,
                           locked=locked, recent=recent)


@bp.route("/unlock/<int:user_id>", methods=["POST"])  # POST + CSRF token (checked globally)
@admin_required
def unlock(user_id):
    user = query_one("SELECT username FROM users WHERE id = ?", (user_id,))
    if user is not None:
        unlock_user(user_id)
        flash(f"Unlocked {user['username']}.")
    return redirect(url_for("monitor.dashboard"))
