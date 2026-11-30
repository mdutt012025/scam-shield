import pytest
from fastapi.testclient import TestClient

from scamshield.api import app
from scamshield.mcp_server import mcp


@pytest.fixture(autouse=True)
def no_llm(monkeypatch):
    for var in ("GOOGLE_API_KEY", "GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(var, raising=False)


def test_health_reports_rules_engine_without_key():
    with TestClient(app) as c:
        assert c.get("/health").json()["engine"] == "rules"


def test_analyze_endpoint():
    with TestClient(app) as c:
        r = c.post(
            "/api/analyze",
            json={"text": "You won Rs 25,00,000 in KBC lucky draw. Pay processing fee Rs 7,500 to claim."},
        )
        assert r.status_code == 200
        body = r.json()
        assert body["analysis"]["verdict"] in {"scam", "suspicious"}
        assert body["engine"] == "rules"


def test_rejects_empty_and_oversized_input():
    with TestClient(app) as c:
        assert c.post("/api/analyze", json={"text": ""}).status_code == 422
        assert c.post("/api/analyze", json={"text": "x" * 5000}).status_code == 422


def test_ui_served():
    with TestClient(app) as c:
        assert "Scam Shield" in c.get("/").text


@pytest.mark.anyio
async def test_mcp_server_exposes_tools():
    names = {t.name for t in await mcp.list_tools()}
    assert {"analyze_message", "check_link", "find_scam_pattern"} <= names


@pytest.mark.anyio
async def test_mcp_check_link_tool_runs():
    result = await mcp.call_tool("check_link", {"url": "http://sbi-kyc-update.xyz"})
    assert "sbi-kyc-update.xyz" in str(result)


def test_screenshot_model_failure_returns_503(monkeypatch):
    from scamshield import service

    async def boom(*a, **k):
        raise RuntimeError("quota exceeded")

    monkeypatch.setenv("GOOGLE_API_KEY", "dummy")
    monkeypatch.setattr(service, "transcribe_image", boom)
    with TestClient(app) as c:
        r = c.post("/api/analyze-image", files={"image": ("s.png", b"\x89PNG", "image/png")})
        assert r.status_code == 503
