import os
import tempfile

# Must be set before the app is imported (settings are read at import time).
_tmp = tempfile.mkdtemp()
os.environ["DEFYNEX_DB_PATH"] = os.path.join(_tmp, "test.db")
os.environ["DEFYNEX_ENV"] = "development"
os.environ["DEFYNEX_COOKIE_SECURE"] = "false"
os.environ["DEFYNEX_ALLOW_REGISTER"] = "true"
os.environ["DEFYNEX_ADMIN_USERNAME"] = "admin"

from app import auth  # noqa: E402

os.environ["DEFYNEX_ADMIN_PASSWORD_HASH"] = ""
from app import config  # noqa: E402

config.ADMIN_PASSWORD_HASH = auth.hash_password("admin-password-123")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import rate_limit  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_limits():
    rate_limit._calls.clear()
    config.ALLOW_REGISTER = True
    yield


@pytest.fixture()
def client():
    return TestClient(app, base_url="http://localhost")


def login(c, user, pw):
    r = c.post("/api/auth/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": r.json()["csrf_token"]}


CODES = {}


@pytest.fixture(autouse=True)
def _capture_mail(monkeypatch):
    from app import mailer
    CODES.clear()
    monkeypatch.setattr(mailer, "send_code", lambda email, code: CODES.__setitem__(email, code) or True)


def register(c, email, pw="a-long-password-1"):
    r = c.post("/api/auth/register/start", json={"email": email, "password": pw})
    assert r.status_code == 202, r.text
    r = c.post("/api/auth/register/verify", json={"email": email, "code": CODES[email.lower()]})
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": r.json()["csrf_token"]}
