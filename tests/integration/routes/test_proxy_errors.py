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


def test_unreachable_target_redacts_secrets_in_502_detail(monkeypatch):
    secret_key = "fake_proxy_key_12345"
    secret_pass = "fake_proxy_pass_12345"

    class SecretDeadTarget:
        async def fn(self, prompt):
            raise httpx.ConnectError(
                f"Failed to reach https://user:{secret_pass}@llm.example/v1?api_key={secret_key}"
            )

    monkeypatch.setattr(proxy, "get_current_run", lambda: {"spec": SecretDeadTarget()})
    body = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
    response = TestClient(app).post("/proxy/chat/completions", json=body)
    assert response.status_code == 502
    detail = response.json()["detail"]
    assert secret_key not in detail
    assert secret_pass not in detail
    assert "https://***@llm.example/v1?api_key=***" in detail
