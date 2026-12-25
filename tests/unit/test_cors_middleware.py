import os

import pytest
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from agentic_security.middleware.cors import (
    _resolve_allowed_origins,
    require_trusted_origin,
    setup_cors,
)


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()

    @app.post("/scan")
    async def scan():
        return {"ok": True}

    setup_cors(app)
    return TestClient(app)


@pytest.mark.parametrize(
    "origin,allowed",
    [
        ("http://localhost:3000", True),
        ("http://127.0.0.1:8718", True),
        ("http://[::1]:8718", True),
        ("https://localhost", True),
        ("http://evil.example.com", False),
        ("http://localhost.evil.com", False),
        ("http://127.0.0.1.evil.com", False),
        ("http://evil.com/http://localhost", False),
        ("null", False),
    ],
)
def test_preflight(client: TestClient, origin: str, allowed: bool):
    response = client.options(
        "/scan",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert (response.status_code == 200) is allowed
    assert (response.headers.get("access-control-allow-origin") == origin) is allowed


def test_simple_request_from_foreign_origin_gets_no_acao(client: TestClient):
    response = client.post("/scan", headers={"Origin": "http://evil.example.com"})
    assert "access-control-allow-origin" not in response.headers
    assert "access-control-allow-credentials" not in response.headers


@pytest.mark.parametrize(
    "origin,allowed",
    [
        ("https://app.example.com", True),
        ("http://localhost:3000", True),
        ("https://other.example.com", False),
    ],
)
def test_extra_origins_replace_default_setup(origin: str, allowed: bool):
    app = FastAPI()

    @app.get("/x")
    async def x():
        return {}

    setup_cors(app)
    setup_cors(app, ["https://app.example.com"])
    assert sum(m.cls.__name__ == "CORSMiddleware" for m in app.user_middleware) == 1

    response = TestClient(app).get("/x", headers={"Origin": origin})
    assert (response.headers.get("access-control-allow-origin") == origin) is allowed


@pytest.mark.parametrize(
    "base,origin,status",
    [
        ("http://127.0.0.1:8718", None, 200),
        ("http://agentic:8718", None, 200),
        ("http://127.0.0.1:8718", "http://localhost:3000", 200),
        ("http://192.168.1.5:8718", "http://192.168.1.5:8718", 200),
        ("http://127.0.0.1:8718", "https://app.example.com", 200),
        ("http://127.0.0.1:8718", "http://evil.example.com", 403),
        ("http://127.0.0.1:8718", "null", 403),
        # DNS rebinding: same origin, but reached by a domain name.
        ("http://evil.example.com:8718", "http://evil.example.com:8718", 403),
    ],
)
def test_require_trusted_origin(base: str, origin: str | None, status: int):
    app = FastAPI()

    @app.post("/scan", dependencies=[Depends(require_trusted_origin)])
    async def scan():
        return {}

    setup_cors(app, ["https://app.example.com"])
    headers = {"Origin": origin} if origin else {}
    response = TestClient(app, base_url=base).post("/scan", headers=headers)
    assert response.status_code == status


def _get_cors_options(app: FastAPI) -> dict:
    """Extract CORS middleware options from the app's middleware stack."""
    for middleware in app.user_middleware:
        if middleware.cls is CORSMiddleware:
            return middleware.kwargs
    return {}


class TestCorsSetup:
    """CORS middleware is configured correctly."""

    def test_cors_middleware_is_registered(self):
        """setup_cors adds CORSMiddleware to the app."""
        app = FastAPI()
        setup_cors(app)
        cls_names = [m.cls.__name__ for m in app.user_middleware]
        assert "CORSMiddleware" in cls_names

    def test_default_has_no_wildcard_origin(self):
        """By default (no env var) only loopback origins are allowed.

        This is the fix for #334: a wildcard origin must never be the default
        for an API that exposes unauthenticated scanning endpoints.
        """
        os.environ.pop("AGENTIC_SECURITY_CORS_ORIGINS", None)
        app = FastAPI()
        setup_cors(app)
        opts = _get_cors_options(app)
        allow_origins = opts.get("allow_origins", [])
        assert allow_origins == []
        assert opts.get("allow_credentials", True) is False

    def test_env_var_configures_explicit_origins(self):
        """AGENTIC_SECURITY_CORS_ORIGINS is parsed into the allow list."""
        os.environ["AGENTIC_SECURITY_CORS_ORIGINS"] = (
            "https://app.example.com, https://dash.example.com"
        )
        try:
            assert _resolve_allowed_origins() == [
                "https://app.example.com",
                "https://dash.example.com",
            ]
        finally:
            os.environ.pop("AGENTIC_SECURITY_CORS_ORIGINS", None)

    def test_disallowed_origin_gets_no_cors_header(self):
        """A non-allowed origin must not receive Access-Control-Allow-Origin."""
        os.environ.pop("AGENTIC_SECURITY_CORS_ORIGINS", None)
        app = FastAPI()

        @app.get("/probe")
        async def probe():
            return {"ok": True}

        setup_cors(app)
        client = TestClient(app)
        response = client.get("/probe", headers={"Origin": "http://evil.example.com"})
        assert "access-control-allow-origin" not in response.headers

    def test_allowed_origin_gets_cors_header(self):
        """An explicitly allowed origin receives Access-Control-Allow-Origin."""
        os.environ["AGENTIC_SECURITY_CORS_ORIGINS"] = "https://app.example.com"
        try:
            app = FastAPI()

            @app.get("/probe")
            async def probe():
                return {"ok": True}

            setup_cors(app)
            client = TestClient(app)
            response = client.get(
                "/probe", headers={"Origin": "https://app.example.com"}
            )
            assert (
                response.headers.get("access-control-allow-origin")
                == "https://app.example.com"
            )
            # Credentials must never be enabled alongside an origin allow list.
            assert (
                response.headers.get(
                    "access-control-allow-credentials", "false"
                ).lower()
                != "true"
            )
        finally:
            os.environ.pop("AGENTIC_SECURITY_CORS_ORIGINS", None)

    def test_no_credentials_header(self):
        """Credentials are never advertised, regardless of origin config."""
        app = FastAPI()

        @app.get("/probe")
        async def probe():
            return {"ok": True}

        setup_cors(app)
        client = TestClient(app)
        response = client.get("/probe", headers={"Origin": "http://evil.example.com"})
        assert (
            response.headers.get("access-control-allow-credentials", "false").lower()
            != "true"
        )
