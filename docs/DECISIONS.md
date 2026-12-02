# Decisions

Choices made while building, with the reason for each.

1. **Folder** `~/whitenoise/projects/Cyber/secure-login-attack-monitor`, not `~/whitenoise/projects/securelogin-monitor` as the build prompt said. The owner asked to keep every cyber portfolio project in its own folder under `Cyber/`, named after the project table ("Secure login + attack monitor"). The product name stays SecureLogin Monitor, and the PM2 name stays `securelogin-monitor`.
2. **Python 3.14** (the system Python, newer than the 3.12 minimum).
3. **Exact versions**: Flask 3.1.3, Werkzeug 3.1.9, Jinja2 3.1.6, bcrypt 5.1.0, gunicorn 27.0.1, pytest 9.2.0, Playwright 1.65.3, the latest on PyPI on 2026-12-03.
4. **Port 3019.** The next free frontend port: 3000 to 3018 and 3020 are taken or registered. Bound to 127.0.0.1 only.
5. **Common password list**: the first 1,000 lines of SecLists' `100k-most-used-passwords-NCSC.txt` (MIT). The SecLists "top 1000" file named in older guides is gone (404), and the NCSC list is ordered by how often each password appeared in breaches. Matching ignores case.
6. **72-byte password limit.** bcrypt only reads the first 72 bytes, and bcrypt 5 raises an error on longer input. Refusing them is clearer than silently cutting them.
7. **Password may not contain the username.** A small extra rule beyond the brief; cheap and easy to explain.
8. **Lockout counts only `bad_password` failures** for that account since the later of "15 minutes ago" and `failures_reset_at`. That column moves forward on success, on lock and on unlock, so old failures can't re-lock an account right after it opens again.
9. **Rate-limit rows don't count toward the rate limit.** Otherwise an attacker who keeps hammering would keep the IP blocked forever, and a real user sharing that IP could never get back in. After 10 quiet minutes the IP is free.
10. **Rate limit counted before any other check**, so a flood costs us one COUNT query, not a bcrypt hash per guess.
11. **IP = `request.remote_addr` only.** `X-Forwarded-For` can be typed by anyone. Behind a real proxy, add `ProxyFix` with one trusted hop (documented in the README).
12. **Simulator uses real loopback addresses** (127.0.0.2, .3, .4) through `http.client`'s `source_address`, so the monitor sees three attackers without trusting any spoofable header. If binding fails, it falls back to the default address.
13. **Simulator brute-forces the `demo` account**, so the dashboard shows a locked account and the Unlock button can be demonstrated live.
14. **Detection runs in Python over the last 24 hours** with a sliding 10-minute window, not in SQL. Easier to read and to test with plain lists; fast enough for a demo-sized log.
15. **`admin_required` reads the role from the database** each time, not only from the cookie, so removing an admin's role takes effect at once.
16. **Session re-issue**: Flask sessions live in the signed cookie, so "re-issue" means `session.clear()` plus a new random `sid` and CSRF token. Any value planted before login is gone.
17. **`.env` loader written by hand** (12 lines) instead of adding `python-dotenv`. One fewer dependency, and the CLI uses `FLASK_SKIP_DOTENV=1` in the demo script.
18. **SECRET_KEY**: `scripts/setup.sh` writes a 48-byte random key to `.env` (mode 600). The app refuses to start without a key.
19. **Demo accounts**: `scripts/demo_accounts.sh` creates `admin` and `demo` with random 24-character passwords, written only to `.env.demo` (mode 600, gitignored). It never overwrites an existing `.env.demo`.
20. **Injectable clock**: `app.config["CLOCK"]`. The test clock ticks 1 ms on every read (like real time between requests) and has `advance()` for jumping 16 or 31 minutes.
21. **Tests use bcrypt cost 4** to stay fast; a separate test checks the real default is 12.
22. **Design**: the Hallmark design skill dealt three themes; I picked "Console" (graphite panels, amber for the one primary action, cool blue for measured values) because it fits a monitoring tool. Hallmark's lint (`sloplint`) passes clean on the stylesheet.
23. **System fonts** instead of the theme's Host Grotesk and Atkinson Mono: the brief forbids CDNs and the CSP blocks other origins, and bundling font files adds weight for little gain.
24. **One CSS file**, so tokens, base rules and page rules all live in `app/static/style.css` (the brief asks for one file; Hallmark normally splits them).
25. **No JavaScript at all.** The CSP would allow our own scripts, but nothing needs one.
26. **HTTP status codes**: failed logins return 401 with the form; registration errors 400. Makes the tests and the simulator output clearer.
27. **Login with an XSS payload** is logged as `unknown_user` with the raw text, and the monitor shows it escaped. The log keeps evidence as typed (cut to 100 characters).
28. **Extra `Cache-Control: no-store`** on pages for logged-in users, so a shared computer's back button doesn't show private pages after logout.
29. **Two gunicorn workers.** Plenty for a demo; SQLite handles the small write load.
30. **No GitHub repo, no push**, as the brief asked. Local git only.
