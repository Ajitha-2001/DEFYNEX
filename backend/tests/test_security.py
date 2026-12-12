from pathlib import Path

from fastapi.testclient import TestClient

from app import auth, config, rate_limit
from app.main import app
from .conftest import CODES, login, register

SAMPLE = Path(__file__).resolve().parent.parent / "sample_logs" / "incident_powershell_credtheft.jsonl"


def new_client():
    return TestClient(app, base_url="http://localhost")


def upload(c, headers):
    return c.post("/api/alerts/ingest-logs", headers=headers,
                  files={"file": ("x.jsonl", SAMPLE.read_bytes())})


# ------------------------------------------------------------ sign-up
def test_signup_with_email_code():
    c = new_client()
    h = register(c, "Person@Gmail.com")
    s = c.get("/api/auth/session").json()
    assert s["authenticated"] and s["username"] == "person@gmail.com" and s["role"] == "member"
    assert h["X-CSRF-Token"]


def test_disposable_email_rejected(client):
    for addr in ("x@mailinator.com", "x@sub.yopmail.com", "x@guerrillamail.com"):
        r = client.post("/api/auth/register/start", json={"email": addr, "password": "a-long-password-1"})
        assert r.status_code == 422, addr
    assert not CODES


def test_bad_email_rejected(client):
    for addr in ("notanemail", "a@b", "a..b@gmail.com", "@gmail.com"):
        r = client.post("/api/auth/register/start", json={"email": addr, "password": "a-long-password-1"})
        assert r.status_code == 422, addr


def test_wrong_code_and_lockout(client):
    client.post("/api/auth/register/start", json={"email": "z@outlook.com", "password": "a-long-password-1"})
    real = CODES["z@outlook.com"]
    wrong = "000000" if real != "000000" else "111111"
    for _ in range(config.CODE_MAX_ATTEMPTS):
        assert client.post("/api/auth/register/verify", json={"email": "z@outlook.com", "code": wrong}).status_code == 400
    # Even the right code is refused once attempts are exhausted.
    assert client.post("/api/auth/register/verify", json={"email": "z@outlook.com", "code": real}).status_code == 400


def test_existing_account_gets_no_code_and_same_answer(client):
    register(new_client(), "dup@gmail.com")
    CODES.clear()
    r = client.post("/api/auth/register/start", json={"email": "dup@gmail.com", "password": "a-long-password-1"})
    assert r.status_code == 202 and not CODES


def test_registration_can_be_closed(client):
    config.ALLOW_REGISTER = False
    r = client.post("/api/auth/register/start", json={"email": "a@gmail.com", "password": "a-long-password-1"})
    assert r.status_code == 403
    assert client.get("/api/auth/session").json()["allow_register"] is False


def test_email_signup_rate_limit(monkeypatch):
    monkeypatch.setattr(config, "REGISTER_LIMIT_PER_HOUR", 2)
    codes = [new_client().post("/api/auth/register/start",
                               json={"email": f"u{i}@gmail.com", "password": "a-long-password-1"}).status_code
             for i in range(3)]
    assert codes == [202, 202, 429]


def test_password_login_after_signup():
    register(new_client(), "login@gmail.com", "another-long-pass-9")
    login(new_client(), "login@gmail.com", "another-long-pass-9")


# -------------------------------------------------- chat-only members
def test_members_are_chat_only():
    c = new_client()
    h = register(c, "member@gmail.com")
    assert c.post("/api/chat", json={"message": "what is lateral movement?"}, headers=h).status_code == 200
    assert upload(c, h).status_code == 403
    assert c.post("/api/ioc/analyze", json={"value": "1.1.1.1", "type": "ip"}, headers=h).status_code == 403
    assert c.post("/api/alerts/1/investigate", headers=h).status_code == 403
    assert c.post("/api/alerts/1/report", headers=h).status_code == 403
    assert c.patch("/api/alerts/1/status", json={"status": "Closed"}, headers=h).status_code == 403
    assert c.get("/api/alerts").json() == []


def test_requires_sign_in(client):
    assert client.get("/api/alerts").status_code == 401
    assert client.post("/api/chat", json={"message": "hi"}).status_code in (401, 403)


# ----------------------------------------------- analysts / isolation
def test_analysts_only_see_their_own_alerts(monkeypatch):
    monkeypatch.setitem(config.EXTRA_USERS, "analyst2", auth.hash_password("analyst-password-2"))
    monkeypatch.setitem(config.EXTRA_USERS, "analyst3", auth.hash_password("analyst-password-3"))
    a, b, admin = new_client(), new_client(), new_client()
    ha = login(a, "analyst2", "analyst-password-2")
    hb = login(b, "analyst3", "analyst-password-3")
    assert upload(a, ha).status_code == 200
    mine = a.get("/api/alerts").json()
    assert mine and b.get("/api/alerts").json() == []
    aid = mine[0]["id"]
    assert b.get(f"/api/alerts/{aid}").status_code == 404
    assert b.patch(f"/api/alerts/{aid}/status", json={"status": "Closed"}, headers=hb).status_code == 404
    login(admin, "admin", "admin-password-123")
    assert any(x["id"] == aid for x in admin.get("/api/alerts").json())


def test_per_user_rate_limit_ignores_ip_rotation(monkeypatch):
    monkeypatch.setattr(config, "AI_LIMIT_PER_HOUR", 2)
    c = new_client()
    h = register(c, "carol@gmail.com")
    ips = iter(f"10.0.0.{i}" for i in range(50))
    monkeypatch.setattr(rate_limit, "client_ip", lambda request: next(ips))
    codes = [c.post("/api/chat", json={"message": "hi"}, headers=h).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_csrf_required_for_writes():
    c = new_client()
    register(c, "dave@gmail.com")
    assert c.post("/api/chat", json={"message": "hi"}).status_code == 403


def test_foreign_origin_blocked():
    c = new_client()
    h = register(c, "erin@gmail.com")
    r = c.post("/api/chat", json={"message": "hi"}, headers={**h, "Origin": "https://evil.example"})
    assert r.status_code == 403


# -------------------------------------------------------------- Google
def test_google_disabled_by_default(client):
    assert client.get("/api/auth/google/start", follow_redirects=False).status_code == 404
    assert client.get("/api/auth/session").json()["google_enabled"] is False


def test_google_state_mismatch_rejected(client, monkeypatch):
    monkeypatch.setattr(config, "GOOGLE_ENABLED", True)
    r = client.get("/api/auth/google/callback?code=x&state=bad", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].endswith("#auth=failed")
