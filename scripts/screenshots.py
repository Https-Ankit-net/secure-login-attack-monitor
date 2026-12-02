#!/usr/bin/env python3
"""Take the README screenshots with headless Chromium (Playwright).

Step 1 (before the simulator):  python scripts/screenshots.py before
Step 2 (after the simulator):   python scripts/screenshots.py after
Reads the demo logins from .env.demo. Local use only.
"""
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "screenshots"
URL = "http://127.0.0.1:3019"


def demo_logins():
    pairs = dict(line.split("=", 1) for line in (ROOT / ".env.demo").read_text().splitlines()
                 if "=" in line and not line.startswith("#"))
    return pairs


def login(page, user, password):
    page.goto(f"{URL}/login")
    page.fill("#username", user)
    page.fill("#password", password)
    page.click("button[type=submit].btn-primary")


def main(stage):
    creds = demo_logins()
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1280, "height": 800})
        if stage == "before":
            page.goto(f"{URL}/register")
            page.fill("#username", "new_student")
            page.fill("#password", "qwerty123456")
            page.fill("#confirm", "qwerty123456")
            page.click("button[type=submit].btn-primary")
            page.screenshot(path=OUT / "01-register-common-password.png")

            login(page, "admin", "guess-1234567")
            page.screenshot(path=OUT / "02-login-error.png")

            login(page, creds["USER_USERNAME"], creds["USER_PASSWORD"])
            page.screenshot(path=OUT / "04-profile.png")
            page.click("text=Log out")
        else:
            # The simulator brute-forced 'demo', so even the right password is refused.
            login(page, creds["USER_USERNAME"], creds["USER_PASSWORD"])
            page.screenshot(path=OUT / "03-lockout.png")

            login(page, creds["ADMIN_USERNAME"], creds["ADMIN_PASSWORD"])
            page.goto(f"{URL}/monitor/")
            page.screenshot(path=OUT / "05-attack-monitor.png", full_page=True)
        browser.close()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "before")
