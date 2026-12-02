# SecureLogin Monitor

A Flask login system built to resist the common web attacks. It logs every login attempt and gives the admin an "attack monitor" page that flags brute-force and password-spraying attacks.

I built it to show, in working code, the security ideas that come up again and again: SQL injection, hashing and salting, brute force, authentication vs authorization, XSS and CSRF, least privilege, and logging with detection. Every defence has a test that proves it works.

![Attack monitor after the simulator ran](docs/screenshots/05-attack-monitor.png)

## Features

Each feature is mapped to the part of the CIA triad it protects (Confidentiality, Integrity, Availability) and to the OWASP Top 10 (2021) item it addresses.

| Feature | What it does | CIA | OWASP Top 10 |
|---|---|---|---|
| Parameterized SQL | Every query uses `?` placeholders, so input is data, never SQL code | C, I | A03 Injection |
| bcrypt hashing (cost 12) | Passwords stored only as salted bcrypt hashes; the salt is random per user | C | A02 Cryptographic Failures |
| Password policy | At least 12 characters, not one of the 1,000 most common passwords, at most 72 bytes | C | A07 Identification and Authentication Failures |
| No username enumeration | Same message and the same bcrypt work for an unknown user and a wrong password | C | A07 |
| Account lockout | 5 bad passwords in 15 minutes lock the account for 15 minutes | C | A07 |
| Per-IP rate limit | More than 20 attempts from one IP in 10 minutes gets HTTP 429 | A, C | A07, A04 Insecure Design |
| Safe sessions | Signed cookie, HttpOnly, SameSite=Lax, Secure on HTTPS, new session at login, 30-minute idle timeout | C, I | A07 |
| CSRF tokens | A secret token on every form, checked with a constant-time compare; missing or wrong means 400 | I | A01 Broken Access Control |
| Roles and least privilege | `user` and `admin`; admins only made from the command line; non-admins get 403 | C, I | A01 Broken Access Control |
| Security headers | CSP `default-src 'self'`, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: same-origin` | C, I | A05 Security Misconfiguration |
| Output escaping | Jinja2 autoescaping, so `<script>` in a username shows as text | I | A03 Injection (XSS) |
| Audit log | Every attempt: UTC time, username tried, IP, browser, result and reason | I | A09 Security Logging and Monitoring Failures |
| Attack monitor | Brute-force and spraying rules, locked accounts with Unlock, last 50 attempts | A, I | A09 |
| Attack simulator | Brute force, spraying and SQL injection against your own machine only | | A09 (test the detection) |
| Profile page | A user sees only their own last 5 attempts | C | A01 Broken Access Control |

## Screenshots

| | |
|---|---|
| ![Register refuses a common password](docs/screenshots/01-register-common-password.png) | ![Generic login error](docs/screenshots/02-login-error.png) |
| Register refuses `qwerty123456` because it's on the common list | The same message for a wrong password and an unknown user |
| ![Locked account](docs/screenshots/03-lockout.png) | ![User profile](docs/screenshots/04-profile.png) |
| After the brute-force burst even the right password is refused | A user's own last five attempts |

## Run it

Needs Python 3.12 or newer, on Linux or macOS.

```bash
bash scripts/setup.sh            # venv, packages, .env with a random SECRET_KEY, database
bash scripts/demo_accounts.sh    # admin + demo user; passwords go only to .env.demo
.venv/bin/gunicorn --bind 127.0.0.1:3019 wsgi:app
```

Open http://127.0.0.1:3019. Make your own admin with `.venv/bin/flask --app app create-admin` (it asks for a username and a hidden password). There is no way to become an admin from the website.

On this machine it runs under PM2 as `securelogin-monitor` on port 3019 (`pm2 logs securelogin-monitor`).

Tests:

```bash
.venv/bin/python -m pytest -q
```

## The attack demo

```bash
.venv/bin/python scripts/simulate_attack.py --url http://127.0.0.1:3019
# add --rate-limit to also show the HTTP 429 limit
```

It runs three bursts, each from its own loopback address (Linux answers on all of `127.x.x.x`, so no header is faked):

1. **Brute force** from 127.0.0.2: 12 wrong passwords for `demo`. The account locks after 5.
2. **Password spraying** from 127.0.0.3: one password against 7 usernames.
3. **SQL injection** from 127.0.0.4: `' OR '1'='1`, `admin'--` and friends. None log in.

Then log in as `admin` (password in `.env.demo`) and open the attack monitor. It shows 127.0.0.2 as brute force, 127.0.0.3 as spraying and `demo` as locked, with an Unlock button.

The simulator refuses any target except `127.0.0.1` or `localhost`. Attacking systems you don't own is illegal, so the tool can't be aimed at them.

## Limits, and what production would add

This is a teaching project, so some things are left out on purpose:

- **HTTPS.** Run behind a TLS reverse proxy and set `SESSION_COOKIE_SECURE=1`. Behind a proxy, use Werkzeug's `ProxyFix` with exactly one trusted hop so the real client IP is used.
- **MFA.** A second factor (TOTP app or WebAuthn passkey) would stop most password attacks outright.
- **CAPTCHA or proof of work** after a few failures, instead of only locking the account.
- **Central logging and a SIEM.** Ship the audit log to Splunk, Elastic or Wazuh, alert on the rules in real time, keep logs where an attacker on this box can't edit them.
- **Account lockout is a denial-of-service lever.** Anyone can lock a known username. Production would lean more on per-IP and per-device signals, and notify the owner.
- **Lockout reveals existence.** Only real accounts can show "locked". A fuller fix shows the same message for unknown names after 5 tries.
- **Distributed attacks.** One attacker using thousands of IPs stays under the per-IP rules. That needs reputation data and global rate limits.
- **SQLite** is fine for a demo; production would use PostgreSQL and a migration tool.
- **Password reset and email verification** aren't built.

## Credits

`app/data/common-passwords.txt` is the first 1,000 lines of `100k-most-used-passwords-NCSC.txt` from [SecLists](https://github.com/danielmiessler/SecLists) (MIT licence), which comes from the UK National Cyber Security Centre's list of passwords most often seen in breaches.

## More documentation

- [docs/SECURITY-DESIGN.md](docs/SECURITY-DESIGN.md): threats, controls, where they live in the code and the test that proves each one
- [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md): every file explained, step by step through a login and through the brute-force rule
- [docs/DECISIONS.md](docs/DECISIONS.md): the choices made while building, and why
