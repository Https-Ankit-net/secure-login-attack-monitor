#!/usr/bin/env python3
"""Attack simulator for the SecureLogin Monitor demo. LOCAL USE ONLY.

It fires three kinds of fake attack at your own running app so the admin
attack monitor has something to show:
  1. brute force      : many wrong passwords for one account, from 127.0.0.2
  2. password spraying: one common password against many usernames, from 127.0.0.3
  3. SQL injection    : classic payloads in the login form, from 127.0.0.4
  (optional) --rate-limit: 22 quick attempts from 127.0.0.5 to show HTTP 429

Linux answers on every 127.x.x.x address, so each attack really comes from a
different source IP without faking any header.

It refuses any target except 127.0.0.1 or localhost: attacking systems you
don't own is illegal, so the tool can't be pointed at them.

    python scripts/simulate_attack.py --url http://127.0.0.1:3019
"""
import argparse
import http.client
import re
import sys
from urllib.parse import urlencode, urlsplit

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}
UA = "SecureLogin-Simulator/1.0 (lab demo)"


def check_target(url):
    """Return (host, port) if the URL is our own machine, else exit with a reason."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme not in ("http", "https") or host not in ALLOWED_HOSTS:
        raise SystemExit(
            f"Refusing to attack {url!r}: this simulator only runs against 127.0.0.1 or "
            "localhost. Testing systems you don't own or have written permission to test "
            "is illegal (in India, IT Act 2000 section 43/66)."
        )
    return host, parts.port or 80


class Attacker:
    """One fake attacker with its own source IP and its own cookie."""

    def __init__(self, host, port, source_ip):
        self.host, self.port, self.source_ip, self.cookie = host, port, source_ip, ""

    def _request(self, method, path, body=None):
        source = (self.source_ip, 0) if self.host != "localhost" else None
        try:
            conn = http.client.HTTPConnection(self.host, self.port, timeout=10, source_address=source)
            conn.connect()
        except OSError:  # this machine won't bind 127.0.0.x: fall back to the default
            conn = http.client.HTTPConnection(self.host, self.port, timeout=10)
        headers = {"User-Agent": UA}
        if self.cookie:
            headers["Cookie"] = self.cookie
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        html = resp.read().decode(errors="replace")
        set_cookie = resp.getheader("Set-Cookie")
        if set_cookie:
            self.cookie = set_cookie.split(";", 1)[0]
        conn.close()
        return resp.status, html

    def try_login(self, username, password):
        # Like a real browser: load the form (gets cookie + CSRF token), then post it.
        _, html = self._request("GET", "/login")
        match = re.search(r'name="csrf_token" value="([^"]+)"', html)
        token = match.group(1) if match else ""
        status, _ = self._request("POST", "/login", urlencode(
            {"username": username, "password": password, "csrf_token": token}))
        return status


def run(url, target_user, rate_limit):
    host, port = check_target(url)
    results = []

    def attack(title, source_ip, pairs):
        attacker = Attacker(host, port, source_ip)
        codes = [attacker.try_login(u, p) for u, p in pairs]
        logged_in = sum(1 for c in codes if c == 302)
        print(f"{title:<20} from {source_ip}: {len(codes)} attempts, status codes "
              f"{sorted(set(codes))}, logins that worked: {logged_in}")
        results.append(logged_in)

    guesses = ["password1234", "letmein12345", "iloveyou2026", "welcome12345", "admin1234567",
               "qwertyuiop12", "monkey123456", "dragon123456", "football2026", "sunshine1234",
               "princess1234", "trustno12345"]
    attack("Brute force", "127.0.0.2", [(target_user, g) for g in guesses])

    sprayed = ["admin", "alice", "bob", "root", "test", "support", target_user]
    attack("Password spraying", "127.0.0.3", [(u, "Winter2026!!") for u in sprayed])

    attack("SQL injection", "127.0.0.4", [
        ("' OR '1'='1", "' OR '1'='1"),
        ("admin'--", "anything"),
        ("admin' OR 1=1--", "x"),
        ("admin", "' OR '1'='1"),
    ])

    if rate_limit:
        attack("Rate limit burst", "127.0.0.5", [("ratetest", "wrong-password")] * 22)

    print("\nNo attack logged in." if not any(results) else "\nWARNING: an attack logged in!")
    print(f"Open {url.rstrip('/')}/monitor/ as the admin to see what the monitor caught.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--url", default="http://127.0.0.1:3019", help="the app (localhost only)")
    parser.add_argument("--user", default="demo", help="account to brute-force (it will lock)")
    parser.add_argument("--rate-limit", action="store_true", help="also show the per-IP 429 limit")
    args = parser.parse_args()
    run(args.url, args.user, args.rate_limit)


if __name__ == "__main__":
    main()
