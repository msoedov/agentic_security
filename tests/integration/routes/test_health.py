from fastapi.testclient import TestClient

from agentic_security.app import app


def test_health_check():
    """Test the health check endpoint."""
    client = TestClient(app)

    response = client.get("/health")
    assert response.status_code == 200

    body = response.json()
    assert body["status"] == "ok"
    assert "safe_mode" in body
