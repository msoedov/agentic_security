"""Tests for TrustedOrigin (agentic_security #334)."""

from unittest.mock import patch

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from agentic_security.middleware.cors import setup_cors, require_trusted_origin


def _app_with_guard() -> FastAPI:
    app = FastAPI()
    setup_cors(app)

    @app.post("/stop", dependencies=[Depends(require_trusted_origin)])
    async def stop_scan():
        return {"status": "Scan stopped"}

    @app.post("/scan-csv", dependencies=[Depends(require_trusted_origin)])
    async def scan_csv():
        return {"status": "ok"}

    @app.get("/health")
    async def health():
        return {"ok": True}

    return app


class TestTrustedOrigin:
    def test_allows_requests_without_origin_header(self):
        client = TestClient(_app_with_guard())
        assert client.post("/stop").status_code == 200

    def test_blocks_foreign_origin_on_simple_post(self):
        client = TestClient(_app_with_guard())
        response = client.post(
            "/stop",
            headers={"Origin": "http://evil.example.com"},
        )
        assert response.status_code == 403

    def test_allows_same_origin_post(self):
        client = TestClient(_app_with_guard(), base_url="http://127.0.0.1")
        response = client.post(
            "/stop",
            headers={"Origin": "http://127.0.0.1"},
        )
        assert response.status_code == 200

    def test_allows_explicitly_allowlisted_origin(self):
        with patch(
            "agentic_security.middleware.cors.get_cors_allow_origins",
            return_value=["https://trusted.example"],
        ):
            client = TestClient(_app_with_guard())
            response = client.post(
                "/scan-csv",
                headers={"Origin": "https://trusted.example"},
            )
        assert response.status_code == 200

    def test_does_not_guard_unlisted_routes(self):
        client = TestClient(_app_with_guard())
        response = client.get(
            "/health",
            headers={"Origin": "http://evil.example.com"},
        )
        assert response.status_code == 200
