import pytest
from fastapi.testclient import TestClient

from app import ai_assistant, config
from app.main import app
from .conftest import register

ENVS = ["DEFYNEX_AI_URL", "DEFYNEX_AI_KEY", "DEFYNEX_MODEL", "COARENA_API_KEY", "GROQ_API_KEY"]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ENVS:
        monkeypatch.delenv(k, raising=False)
    ai_assistant._warned.clear()


def test_no_provider_means_rule_based():
    assert ai_assistant._provider()[0] is None
    assert ai_assistant._call_llm("s", "u") is None


def test_custom_provider_normalizes_url_and_needs_all_three(monkeypatch):
    monkeypatch.setenv("DEFYNEX_AI_KEY", "k")
    monkeypatch.setenv("DEFYNEX_AI_URL", "https://llm.wiro.ai/v1")
    assert ai_assistant._provider()[0] is None            # model missing -> disabled
    monkeypatch.setenv("DEFYNEX_MODEL", "vendor/small-model")
    key, url, model, custom = ai_assistant._provider()
    assert (key, url, model, custom) == ("k", "https://llm.wiro.ai/v1/chat/completions", "vendor/small-model", True)
    monkeypatch.setenv("DEFYNEX_AI_URL", "https://llm.wiro.ai/v1/chat/completions/")
    assert ai_assistant._provider()[1] == "https://llm.wiro.ai/v1/chat/completions"


def test_custom_provider_requires_https(monkeypatch):
    monkeypatch.setenv("DEFYNEX_AI_KEY", "k")
    monkeypatch.setenv("DEFYNEX_AI_URL", "http://insecure.example/v1")
    monkeypatch.setenv("DEFYNEX_MODEL", "m")
    assert ai_assistant._provider()[0] is None


def test_custom_beats_coarena_and_groq(monkeypatch):
    monkeypatch.setenv("COARENA_API_KEY", "c")
    monkeypatch.setenv("GROQ_API_KEY", "g")
    monkeypatch.setenv("DEFYNEX_AI_KEY", "k")
    monkeypatch.setenv("DEFYNEX_AI_URL", "https://x.example/v1")
    monkeypatch.setenv("DEFYNEX_MODEL", "m")
    assert ai_assistant._provider()[3] is True


def test_groq_default_model(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "g")
    assert ai_assistant._provider()[2] == "llama-3.3-70b-versatile"


def test_request_sends_both_auth_headers_and_parses_reply(monkeypatch):
    monkeypatch.setenv("DEFYNEX_AI_KEY", "secret-key")
    monkeypatch.setenv("DEFYNEX_AI_URL", "https://llm.wiro.ai/v1")
    monkeypatch.setenv("DEFYNEX_MODEL", "vendor/small-model")
    seen = {}

    class R:
        def raise_for_status(self):
            pass

        def json(self):
            return {"choices": [{"message": {"content": " hello "}}]}

    def fake_post(url, headers, json, **kw):
        seen.update(url=url, headers=headers, body=json)
        return R()

    monkeypatch.setattr(ai_assistant.httpx, "post", fake_post)
    assert ai_assistant._call_llm("sys", "hi") == "hello"
    assert seen["url"] == "https://llm.wiro.ai/v1/chat/completions"
    assert seen["headers"]["Authorization"] == "Bearer secret-key" and seen["headers"]["x-api-key"] == "secret-key"
    assert seen["body"]["model"] == "vendor/small-model"


def test_daily_caps_per_user_and_global(monkeypatch):
    monkeypatch.setattr(config, "AI_DAILY_LIMIT_PER_USER", 2)
    c = TestClient(app, base_url="http://localhost")
    h = register(c, "capped@gmail.com")
    codes = [c.post("/api/chat", json={"message": "hi"}, headers=h) for _ in range(3)]
    assert [r.status_code for r in codes] == [200, 200, 429]
    assert codes[2].json()["detail"].startswith("Daily AI limit")

    from app import rate_limit
    rate_limit._calls.clear()
    monkeypatch.setattr(config, "AI_DAILY_LIMIT_PER_USER", 100)
    monkeypatch.setattr(config, "AI_DAILY_LIMIT_GLOBAL", 1)
    c2 = TestClient(app, base_url="http://localhost")
    h2 = register(c2, "other@gmail.com")
    assert c2.post("/api/chat", json={"message": "hi"}, headers=h2).status_code == 200
    assert c2.post("/api/chat", json={"message": "hi"}, headers=h2).status_code == 429


def test_health_reports_active_model_but_not_secrets(monkeypatch):
    c = TestClient(app, base_url="http://localhost")
    assert c.get("/api/health").json()["ai"]["enabled"] is False
    monkeypatch.setenv("DEFYNEX_AI_KEY", "super-secret")
    monkeypatch.setenv("DEFYNEX_AI_URL", "https://llm.wiro.ai/v1")
    monkeypatch.setenv("DEFYNEX_MODEL", "vendor/small-model")
    body = c.get("/api/health").text
    assert "vendor/small-model" in body and "super-secret" not in body and "wiro.ai" not in body
