"""One test per security promise the app makes."""
import sqlite3
import sys

import pytest

from app.db import query_all
from app.monitor import find_brute_force, find_spraying
from conftest import ROOT, STRONG, csrf, login

GENERIC = "Invalid username or password."


def users_table(app):
    with sqlite3.connect(app.config["DATABASE"]) as conn:
        return conn.execute("SELECT * FROM users ORDER BY id").fetchall()


def register(client, username, password):
    token = csrf(client, "/register")
    return client.post("/register", data={"username": username, "password": password,
                                          "confirm": password, "csrf_token": token})


# 1. Hashing and salting
def test_registration_stores_salted_bcrypt_hash(app, client):
    assert register(client, "alice", STRONG).status_code == 302
    assert register(client, "bob", STRONG).status_code == 302
    rows = users_table(app)
    hashes = [r[2] for r in rows]
    for h in hashes:
        assert h.startswith("$2b$") and STRONG not in h  # bcrypt, never plaintext
    assert hashes[0] != hashes[1]  # same password, different salt, different hash
    assert all(r[3] == "user" for r in rows)  # sign-up never makes an admin


def test_production_cost_is_12(app, tmp_path):
    from app import create_app
    real = create_app({"SECRET_KEY": "x", "DATABASE": str(tmp_path / "p.db")})
    assert real.config["BCRYPT_ROUNDS"] == 12


# 2. Password policy
@pytest.mark.parametrize("password", ["short", "qwerty123456", "1q2w3e4r5t6y", "a" * 80])
def test_weak_and_common_passwords_rejected(app, client, password):
    resp = register(client, "carol", password)
    assert resp.status_code == 400
    assert users_table(app) == []


# 3. SQL injection
@pytest.mark.parametrize("username,password", [
    ("' OR '1'='1", "' OR '1'='1"),
    ("admin'--", "anything"),
    ("admin", "' OR 1=1--"),
    ("x'; DROP TABLE users;--", "x"),
])
def test_sql_injection_does_not_log_in(app, client, make_user, username, password):
    make_user("admin", role="admin")
    before = users_table(app)
    resp = login(client, username, password)
    assert resp.status_code == 401 and GENERIC in resp.get_data(as_text=True)
    with client.session_transaction() as s:
        assert "user_id" not in s
    assert users_table(app) == before  # table intact and unchanged


# 4. No username enumeration
def test_unknown_user_and_wrong_password_same_message(client, make_user):
    make_user("dave")
    a = login(client, "nobody_here", "wrong-password-1")
    b = login(client, "dave", "wrong-password-1")
    assert a.status_code == b.status_code == 401
    assert GENERIC in a.get_data(as_text=True) and GENERIC in b.get_data(as_text=True)


# 5. Account lockout with an injectable clock
def test_lockout_after_five_failures_and_expiry(client, make_user, clock):
    make_user("erin")
    for _ in range(5):
        login(client, "erin", "wrong-password-1")
    resp = login(client, "erin", STRONG)  # right password, but locked
    assert resp.status_code == 401 and "locked" in resp.get_data(as_text=True)
    clock.advance(minutes=16)  # the 15-minute lock has passed
    assert login(client, "erin", STRONG).status_code == 302


def test_admin_can_unlock(client, make_user):
    make_user("root_admin", role="admin")
    uid = make_user("frank")
    for _ in range(5):
        login(client, "frank", "wrong-password-1")
    assert "locked" in login(client, "frank", STRONG).get_data(as_text=True)
    login(client, "root_admin", STRONG)
    assert "frank" in client.get("/monitor/").get_data(as_text=True)
    token = csrf(client, "/monitor/")
    assert client.post(f"/monitor/unlock/{uid}", data={"csrf_token": token}).status_code == 302
    client.post("/logout", data={"csrf_token": csrf(client, "/profile")})
    assert login(client, "frank", STRONG).status_code == 302


# 6. Per-IP rate limit
def test_ip_rate_limit_returns_429(client):
    for _ in range(20):
        assert login(client, "ghost", "wrong-password-1", ip="10.9.9.9").status_code == 401
    assert login(client, "ghost", "wrong-password-1", ip="10.9.9.9").status_code == 429
    assert login(client, "ghost", "wrong-password-1", ip="10.9.9.10").status_code == 401  # other IPs fine


# 7. CSRF
def test_post_without_csrf_token_is_400(client, make_user):
    make_user("gina")
    assert client.post("/login", data={"username": "gina", "password": STRONG}).status_code == 400
    assert client.post("/login", data={"username": "gina", "password": STRONG,
                                       "csrf_token": "forged"}).status_code == 400
    assert client.post("/logout").status_code == 400


# 8. Authentication vs authorization
def test_user_gets_403_and_anonymous_is_redirected(client, make_user):
    resp = client.get("/monitor/")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]
    make_user("hank")
    login(client, "hank", STRONG)
    assert client.get("/monitor/").status_code == 403


def test_profile_shows_only_own_attempts(client, make_user):
    make_user("ivy")
    make_user("jack")
    login(client, "jack", STRONG, ip="203.0.113.77")  # jack's attempt from a distinct IP
    client.post("/logout", data={"csrf_token": csrf(client, "/profile")})
    login(client, "ivy", STRONG, ip="198.51.100.5")
    html = client.get("/profile").get_data(as_text=True)
    assert "198.51.100.5" in html and "203.0.113.77" not in html


# 9. Sessions
def test_session_reissued_and_cookie_flags(client, make_user):
    make_user("kate")
    csrf(client)
    with client.session_transaction() as s:
        old_token = s["csrf_token"]
        s["planted"] = "attacker-value"  # pretend an attacker fixed this session
    resp = login(client, "kate", STRONG)
    cookie = resp.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    with client.session_transaction() as s:
        assert "planted" not in s and s["csrf_token"] != old_token and s.get("sid")


def test_idle_timeout(client, make_user, clock):
    make_user("liam")
    login(client, "liam", STRONG)
    assert client.get("/profile").status_code == 200
    clock.advance(minutes=31)
    resp = client.get("/profile")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]


# 10. Security headers
def test_security_headers_present(client):
    h = client.get("/login").headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert h["X-Frame-Options"] == "DENY"
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["Referrer-Policy"] == "same-origin"


# 11. XSS
def test_xss_username_is_escaped_on_monitor(client, make_user):
    make_user("boss", role="admin")
    payload = "<script>alert(1)</script>"
    login(client, payload, "whatever-password")
    login(client, "boss", STRONG)
    html = client.get("/monitor/").get_data(as_text=True)
    assert payload not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


# 12. Detection rules
def rows(spec):
    """spec: list of (minute, ip, username, success)."""
    return [{"ts": f"2026-12-03T09:{m:02d}:00.000000Z", "ip": ip, "username": u, "success": s}
            for m, ip, u, s in spec]


def test_detection_rules_fire_on_attacks():
    brute = rows([(i % 9, "6.6.6.6", "victim", 0) for i in range(12)])
    spray = rows([(i, "7.7.7.7", f"user{i}", 0) for i in range(6)])
    assert "6.6.6.6" in find_brute_force(brute + spray)
    assert "7.7.7.7" not in find_brute_force(brute + spray)
    assert set(find_spraying(brute + spray)) == {"7.7.7.7"}


def test_detection_rules_quiet_on_normal_data():
    # 9 failures spread over an hour, typos by different people, successes
    normal = rows([(i * 6, "1.1.1.1", "amy", 0) for i in range(9)])
    normal += rows([(1, "2.2.2.2", "bo", 0), (2, "2.2.2.2", "bo", 1), (3, "3.3.3.3", "cy", 1)])
    normal += rows([(i * 3, "4.4.4.4", f"u{i}", 0) for i in range(5)])  # 5 names over 12 minutes
    assert find_brute_force(normal) == {}
    assert find_spraying(normal) == {}


# 13. Simulator safety
def test_simulator_refuses_non_localhost():
    sys.path.insert(0, str(ROOT / "scripts"))
    from simulate_attack import check_target
    for bad in ["http://example.com", "http://10.0.0.5:3019", "https://127.0.0.1.evil.com", "http://192.168.1.1"]:
        with pytest.raises(SystemExit):
            check_target(bad)
    assert check_target("http://127.0.0.1:3019") == ("127.0.0.1", 3019)
    assert check_target("http://localhost:3019")[0] == "localhost"


def test_attempts_are_logged_with_reason(app, client, make_user):
    make_user("mona")
    login(client, "mona", "wrong-password-1")
    login(client, "nobody", "wrong-password-1")
    login(client, "mona", STRONG)
    with app.app_context():
        reasons = [r["reason"] for r in query_all("SELECT reason FROM login_attempts ORDER BY id")]
    assert reasons == ["bad_password", "unknown_user", "ok"]
