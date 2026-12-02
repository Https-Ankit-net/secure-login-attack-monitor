"""Shared test setup: a fresh app + database per test, and a clock we control."""
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import create_app  # noqa: E402
from app.auth import create_user  # noqa: E402

STRONG = "correct-horse-battery-42"


class Clock:
    """A fake clock. Tests call clock.advance(minutes=16) instead of sleeping.
    Each read moves it on by 1 ms, like real time between two requests."""
    def __init__(self):
        self.t = datetime(2026, 12, 3, 9, 0, 0, tzinfo=timezone.utc)

    def __call__(self):
        self.t += timedelta(milliseconds=1)
        return self.t

    def advance(self, **kw):
        self.t += timedelta(**kw)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def app(tmp_path, clock):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "DATABASE": str(tmp_path / "test.db"),
        "BCRYPT_ROUNDS": 4,  # fast hashes in tests; production uses 12
        "CLOCK": clock,
    })
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def csrf(client, path="/login"):
    """GET a page and pull the CSRF token out of its form."""
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, username, password, ip="127.0.0.1"):
    token = csrf(client)
    return client.post("/login", data={"username": username, "password": password, "csrf_token": token},
                       environ_overrides={"REMOTE_ADDR": ip})


@pytest.fixture
def make_user(app):
    def _make(username, password=STRONG, role="user"):
        with app.app_context():
            return create_user(username, password, role)
    return _make
