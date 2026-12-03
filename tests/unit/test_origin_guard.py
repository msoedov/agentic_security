"""Tests for OriginGuardMiddleware.

Cross-origin browser requests to state-changing endpoints are rejected with 403.
Same-origin clients and non-browser tools (no Origin header) are unaffected, as
are read-only and preflight requests.
"""

from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.responses import JSONResponse

from agentic_security.middleware.cors import OriginGuardMiddleware


def _make_app(allowed_origins=None):
    app = FastAPI()

    @app.post("/stop")
    async def stop():
        return JSONResponse({"status": "stopped"})

    @app.get("/probe")
    async def probe():
        return JSONResponse({"ok": True})

    @app.options("/probe")
    async def probe_options():
        return JSONResponse({"ok": True})

    app.add_middleware(OriginGuardMiddleware, allowed_origins=allowed_origins or [])
    return app


class TestOriginGuard:
    def test_cross_origin_post_is_rejected(self):
        app = _make_app()
        client = TestClient(app, raise_server_exceptions=True)
        response = client.post("/stop", headers={"Origin": "https://evil.example.com"})
        assert response.status_code == 403

    def test_no_origin_post_is_allowed(self):
        """curl, the CLI and the test suite send no Origin header."""
        app = _make_app()
        client = TestClient(app, raise_server_exceptions=True)
        response = client.post("/stop")
        assert response.status_code == 200

    def test_allowlisted_origin_post_is_allowed(self):
        app = _make_app(["https://example.com"])
        client = TestClient(app, raise_server_exceptions=True)
        response = client.post("/stop", headers={"Origin": "https://example.com"})
        assert response.status_code == 200

    def test_cross_origin_get_is_allowed(self):
        """Read-only requests are not guarded (CORS still limits response access)."""
        app = _make_app()
        client = TestClient(app, raise_server_exceptions=True)
        response = client.get("/probe", headers={"Origin": "https://evil.example.com"})
        assert response.status_code == 200

    def test_options_preflight_is_allowed(self):
        app = _make_app()
        client = TestClient(app, raise_server_exceptions=True)
        response = client.options("/probe", headers={"Origin": "https://evil.example.com"})
        assert response.status_code == 200
