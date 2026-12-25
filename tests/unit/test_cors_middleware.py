import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from agentic_security.middleware.cors import require_trusted_origin, setup_cors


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
