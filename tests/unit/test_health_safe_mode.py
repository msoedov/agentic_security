from fastapi.testclient import TestClient

from agentic_security import safe_mode
from agentic_security.app import app


def test_health_reports_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    response = TestClient(app).get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "safe_mode": True, "chart": True}


def test_health_reports_safe_mode_off(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: False)

    response = TestClient(app).get("/health")

    assert response.json()["safe_mode"] is False
