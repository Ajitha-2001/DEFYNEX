from tests.conftest import login, register


def test_members_requires_sign_in(client):
    assert client.get("/api/admin/members").status_code == 401


def test_members_forbidden_for_registered_member(client):
    register(client, "member1@example.com")
    assert client.get("/api/admin/members").status_code == 403


def test_members_list_for_admin_without_password_hash(client):
    register(client, "member2@example.com")
    client.post("/api/auth/logout", headers={"X-CSRF-Token": client.get("/api/auth/session").json()["csrf_token"]})
    login(client, "admin", "admin-password-123")
    r = client.get("/api/admin/members")
    assert r.status_code == 200, r.text
    data = r.json()
    names = [m["username"] for m in data["members"]]
    assert any("member2@example.com" in n for n in names)
    assert "password" not in r.text.lower()
    assert "scrypt" not in r.text.lower()
