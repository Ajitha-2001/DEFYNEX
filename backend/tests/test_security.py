import json
from pathlib import Path

from fastapi.testclient import TestClient

from app import config, rate_limit
from app.main import app
from .conftest import login, register

SAMPLE = Path(__file__).resolve().parent.parent / "sample_logs" / "incident_powershell_credtheft.jsonl"


def upload(c, headers):
    return c.post("/api/alerts/ingest-logs", headers=headers,
                  files={"file": ("x.jsonl", SAMPLE.read_bytes())})


def test_registration_closed_by_default_setting(client):
    config.ALLOW_REGISTER = False
    r = client.post("/api/auth/register", json={"username": "nobody1", "password": "a-long-password-1"})
    assert r.status_code == 403
    assert client.get("/api/auth/session").json()["allow_register"] is False


def test_requires_sign_in(client):
    assert client.get("/api/alerts").status_code == 401


def test_members_only_see_their_own_alerts():
    alice, bob, admin = (TestClient(app, base_url="http://localhost") for _ in range(3))
    ha = register(alice, "alice01")
    hb = register(bob, "bob0001")
    assert upload(alice, ha).status_code == 200

    a_alerts = alice.get("/api/alerts").json()
    assert a_alerts, "alice should see her upload"
    assert bob.get("/api/alerts").json() == []
    # Direct access to someone else's alert looks like a missing alert.
    aid = a_alerts[0]["id"]
    assert bob.get(f"/api/alerts/{aid}").status_code == 404
    assert bob.patch(f"/api/alerts/{aid}/status", json={"status": "Closed"}, headers=hb).status_code == 404
    assert bob.post(f"/api/alerts/{aid}/investigate", headers=hb).status_code == 404
    assert bob.post("/api/chat", json={"message": "hi", "alert_id": aid}, headers=hb).status_code == 404
    assert bob.get("/api/alerts/summary").json()["total"] == 0

    login(admin, "admin", "admin-password-123")
    assert any(a["id"] == aid for a in admin.get("/api/alerts").json())


def test_per_user_rate_limit_ignores_ip_rotation(monkeypatch):
    monkeypatch.setattr(config, "INGEST_LIMIT_PER_HOUR", 2)
    c = TestClient(app, base_url="http://localhost")
    h = register(c, "carol01")
    ips = iter(f"10.0.0.{i}" for i in range(50))
    # Rotating the source IP must not reset the per-user budget.
    monkeypatch.setattr(rate_limit, "client_ip", lambda request: next(ips))
    codes = [upload(c, h).status_code for _ in range(3)]
    assert codes[:2] == [200, 200] and codes[2] == 429


def test_register_has_its_own_daily_limit(monkeypatch):
    monkeypatch.setattr(config, "REGISTER_LIMIT_PER_DAY", 2)
    codes = []
    for i in range(3):
        c = TestClient(app, base_url="http://localhost")
        codes.append(c.post("/api/auth/register",
                            json={"username": f"user{i}abc", "password": "a-long-password-1"}).status_code)
    assert codes == [200, 200, 429]


def test_csrf_required_for_writes(client):
    register(client, "dave001")
    r = client.post("/api/alerts/ingest-logs", files={"file": ("x.jsonl", b"{}")})
    assert r.status_code == 403


def test_foreign_origin_blocked(client):
    h = register(client, "erin001")
    r = client.patch("/api/alerts/1/status", json={"status": "Closed"},
                     headers={**h, "Origin": "https://evil.example"})
    assert r.status_code == 403
