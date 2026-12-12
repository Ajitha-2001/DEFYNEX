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
    assert s["authenticated"] and s["username"] == "person@gmail.com"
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


# ------------------------------------------- open tools, AI needs sign-in
H = {"X-Defynex": "1"}


def seed_shared_alert():
    from app import models
    from app.database import SessionLocal
    db = SessionLocal()
    a = models.Alert(title="Demo alert", severity="Low", status="Open", source="demo", host="h1", owner=None)
    db.add(a)
    db.commit()
    aid = a.id
    db.close()
    return aid


def test_everything_but_ai_works_without_login():
    c = new_client()
    assert c.get("/api/alerts").status_code == 200
    assert c.get("/api/alerts/summary").status_code == 200
    r = c.post("/api/ioc/analyze", json={"value": "8.8.8.8", "type": "ip"}, headers=H)
    assert r.status_code == 200
    r = upload(c, H)
    assert r.status_code == 200 and r.json()["alerts_created"] >= 1
    mine = c.get("/api/alerts").json()
    assert mine
    # Investigate works (rule-based) and the owner may change status.
    aid = mine[0]["id"]
    inv = c.post(f"/api/alerts/{aid}/investigate", headers=H)
    assert inv.status_code == 200 and inv.json()["ai_generated"] is False
    assert c.patch(f"/api/alerts/{aid}/status", json={"status": "Closed"}, headers=H).status_code == 200


def test_ai_features_need_sign_in():
    c = new_client()
    assert c.post("/api/chat", json={"message": "hi"}, headers=H).status_code == 401
    assert c.post("/api/alerts/1/report", headers=H).status_code == 401


def test_signed_in_member_can_chat_and_use_tools():
    c = new_client()
    h = register(c, "member@gmail.com")
    assert c.post("/api/chat", json={"message": "what is lateral movement?"}, headers=h).status_code == 200
    assert upload(c, h).status_code == 200
    assert c.post("/api/ioc/analyze", json={"value": "1.1.1.1", "type": "ip"}, headers=h).status_code == 200


def test_anonymous_visitors_are_isolated_from_each_other():
    a, b = new_client(), new_client()
    assert upload(a, H).status_code == 200
    assert a.get("/api/alerts").json()
    assert b.get("/api/alerts").json() == []
    aid = a.get("/api/alerts").json()[0]["id"]
    assert b.get(f"/api/alerts/{aid}").status_code == 404
    assert b.patch(f"/api/alerts/{aid}/status", json={"status": "Closed"}, headers=H).status_code == 404


def test_shared_demo_alerts_are_readable_but_read_only():
    aid = seed_shared_alert()
    c = new_client()
    assert any(x["id"] == aid for x in c.get("/api/alerts").json())
    assert c.get(f"/api/alerts/{aid}").status_code == 200
    assert c.post(f"/api/alerts/{aid}/investigate", headers=H).status_code == 200
    assert c.patch(f"/api/alerts/{aid}/status", json={"status": "Closed"}, headers=H).status_code == 403


def test_anonymous_writes_need_the_header(client):
    assert client.post("/api/ioc/analyze", json={"value": "8.8.8.8", "type": "ip"}).status_code == 403


def test_anonymous_limits_are_tighter(monkeypatch):
    monkeypatch.setattr(config, "ANON_IOC_LIMIT_PER_HOUR", 2)
    c = new_client()
    codes = [c.post("/api/ioc/analyze", json={"value": "8.8.8.8", "type": "ip"}, headers=H).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


# ----------------------------------------------- analysts / isolation
def test_signed_in_users_only_see_their_own_alerts(monkeypatch):
    monkeypatch.setitem(config.EXTRA_USERS, "analyst2", auth.hash_password("analyst-password-2"))
    monkeypatch.setitem(config.EXTRA_USERS, "analyst3", auth.hash_password("analyst-password-3"))
    a, b, admin = new_client(), new_client(), new_client()
    ha = login(a, "analyst2", "analyst-password-2")
    hb = login(b, "analyst3", "analyst-password-3")
    assert upload(a, ha).status_code == 200
    mine = a.get("/api/alerts").json()
    assert mine
    aid = mine[0]["id"]
    assert all(x["id"] != aid for x in b.get("/api/alerts").json())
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
