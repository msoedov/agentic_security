"""Unit tests for CORS middleware configuration.

The server defaults to a same-origin-only allowlist (``allow_origins=[]``) so that
unauthenticated, state-changing endpoints (/scan, /scan-csv, /stop, /verify) are
not reachable from arbitrary web origins.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from agentic_security.middleware.cors import (
    allowed_origins,
    setup_cors,
)


def _get_cors_options(app: FastAPI) -> dict:
    """Extract CORS middleware options from the app's middleware stack."""
    for middleware in app.user_middleware:
        if middleware.cls is CORSMiddleware:
            return middleware.kwargs
    return {}


class TestCorsSetup:
    def test_cors_middleware_is_registered(self):
        """setup_cors adds CORSMiddleware to the app."""
        app = FastAPI()
        setup_cors(app)
        assert "CORSMiddleware" in [m.cls.__name__ for m in app.user_middleware]

    def test_default_allowlist_is_same_origin_only(self):
        """Without configuration, allow_origins is [] (no wildcard)."""
        app = FastAPI()
        setup_cors(app)
        assert _get_cors_options(app).get("allow_origins") == []

    def test_allowlist_from_env_var(self, monkeypatch):
        """AGENTIC_SECURITY_CORS_ORIGINS is parsed as a comma-separated list."""
        monkeypatch.setenv("AGENTIC_SECURITY_CORS_ORIGINS", "https://example.com, https://internal.test")
        assert allowed_origins() == ["https://example.com", "https://internal.test"]

    def test_env_var_takes_precedence_over_toml(self, monkeypatch, tmp_path):
        """The env var wins when both it and agentic_security.toml are present."""
        toml_file = tmp_path / "agentic_security.toml"
        toml_file.write_text('[server]\ncors_allow_origins = ["https://toml.example"]\n')
        monkeypatch.setattr("agentic_security.middleware.cors.DEFAULT_CONFIG_PATH", str(toml_file))
        monkeypatch.setenv("AGENTIC_SECURITY_CORS_ORIGINS", "https://env.example")
        assert allowed_origins() == ["https://env.example"]

    def test_allowlist_from_toml(self, monkeypatch, tmp_path):
        """[server] cors_allow_origins in agentic_security.toml is honoured."""
        toml_file = tmp_path / "agentic_security.toml"
        toml_file.write_text('[server]\ncors_allow_origins = ["https://toml.example"]\n')
        monkeypatch.setattr("agentic_security.middleware.cors.DEFAULT_CONFIG_PATH", str(toml_file))
        monkeypatch.delenv("AGENTIC_SECURITY_CORS_ORIGINS", raising=False)
        assert allowed_origins() == ["https://toml.example"]

    def test_wildcard_origins_triggers_warning(self, monkeypatch, recwarn):
        """Configuring '*' is accepted but warns, since it re-opens the issue."""
        monkeypatch.setenv("AGENTIC_SECURITY_CORS_ORIGINS", "*")
        app = FastAPI()
        setup_cors(app)
        runtime_warnings = [w for w in recwarn.list if issubclass(w.category, RuntimeWarning)]
        assert any("'*'" in str(w.message) for w in runtime_warnings)

    def test_cors_rejects_cross_origin_preflight(self):
        """A cross-origin preflight from a non-listed origin gets no ACAO header."""
        app = FastAPI()

        @app.get("/probe")
        async def probe():
            return {"ok": True}

        setup_cors(app)
        client = TestClient(app, raise_server_exceptions=True)
        response = client.options(
            "/probe",
            headers={
                "Origin": "https://evil.example.com",
                "Access-Control-Request-Method": "GET",
            },
        )
        # A non-listed origin is not granted CORS access (preflight rejected).
        assert response.status_code == 400
        assert "access-control-allow-origin" not in response.headers
