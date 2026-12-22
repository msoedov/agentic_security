import httpx
from fastapi.testclient import TestClient

from agentic_security.app import app
from agentic_security.routes import proxy


class DeadTarget:
    async def fn(self, prompt):
        raise httpx.ConnectError("All connection attempts failed")


def test_unreachable_target_returns_502_with_reason(monkeypatch):
    monkeypatch.setattr(proxy, "get_current_run", lambda: {"spec": DeadTarget()})
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    response = TestClient(app).post("/proxy/chat/completions", json=body)
    assert response.status_code == 502
    assert "All connection attempts failed" in response.json()["detail"]
