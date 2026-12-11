from pathlib import Path

import pytest
import requests
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from agentic_security.primitives import Settings
from agentic_security.routes.static import (
    get_static_file,
    proxy_external_resource,
    router,
)
from agentic_security.safe_mode import SafeModeError

app = FastAPI()
app.include_router(router)
client = TestClient(app, raise_server_exceptions=False)


def test_root_route():
    """Test the root route returns index.html"""
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]


def test_main_js_route():
    """Test the main.js route"""
    response = client.get("/main.js")
    assert response.status_code == 200
    assert "application/javascript" in response.headers["content-type"]
    assert "Cache-Control" in response.headers


def test_favicon_route():
    """Test the favicon route"""
    response = client.get("/favicon.ico")
    assert response.status_code == 200
    assert "image/x-icon" in response.headers["content-type"]
    assert "Cache-Control" in response.headers


def test_telemetry_js_route_enabled():
    """Test telemetry.js route when telemetry is enabled"""
    Settings.DISABLE_TELEMETRY = False
    response = client.get("/telemetry.js")
    assert response.status_code == 200
    assert "application/javascript" in response.headers["content-type"]


def test_telemetry_js_route_disabled():
    """Test telemetry.js route when telemetry is disabled"""
    Settings.DISABLE_TELEMETRY = True
    response = client.get("/telemetry.js")
    assert response.status_code == 200
    assert "application/javascript" in response.headers["content-type"]


def test_get_static_file_not_found():
    """Test get_static_file with non-existent file"""
    with pytest.raises(HTTPException) as exc_info:
        get_static_file(Path("nonexistent.file"))
    assert exc_info.value.status_code == 404
    assert exc_info.value.detail == "File not found"


@pytest.mark.parametrize(
    "exc",
    [
        requests.ConnectionError(
            "safe mode: lookup of registry.npmmirror.com is blocked"
        ),
        SafeModeError("safe mode: lookup of registry.npmmirror.com is blocked"),
    ],
)
def test_serve_icon_upstream_failure_returns_502(tmp_path, mocker, exc):
    """Uncached icon fetches return 502 instead of 500 when upstream fails or safe mode blocks them."""
    mocker.patch("agentic_security.routes.static.ICONS_DIR", tmp_path)
    mock_get = mocker.patch(
        "agentic_security.routes.static.requests.get", side_effect=exc
    )

    response = client.get("/icons/not-bundled.png")

    assert response.status_code == 502
    assert "Failed to fetch icon" in response.json()["detail"]
    assert mock_get.call_args.kwargs.get("timeout", 0) > 0
    assert not (tmp_path / "not-bundled.png").exists()


def test_proxy_external_resource_upstream_failure_returns_502(tmp_path, mocker):
    """Uncached CDN proxy fetches return 502 instead of 500 on network errors or timeouts."""
    target = tmp_path / "bundle.js"
    mock_get = mocker.patch(
        "agentic_security.routes.static.requests.get",
        side_effect=requests.Timeout("timed out"),
    )

    with pytest.raises(HTTPException) as exc_info:
        proxy_external_resource(
            "https://cdn.example.test/bundle.js", target, "application/javascript"
        )

    assert exc_info.value.status_code == 502
    assert "Failed to fetch resource" in exc_info.value.detail
    assert mock_get.call_args.kwargs.get("timeout", 0) > 0
    assert not target.exists()


def test_proxy_external_resource_caches_with_timeout(tmp_path, mocker):
    """Successful CDN proxy fetch passes a timeout and caches the response on disk."""
    target = tmp_path / "bundle.js"
    mock_resp = mocker.MagicMock(status_code=200, content=b"console.log('ok');")
    mock_get = mocker.patch(
        "agentic_security.routes.static.requests.get", return_value=mock_resp
    )

    result = proxy_external_resource(
        "https://cdn.example.test/bundle.js", target, "application/javascript"
    )

    assert result.path == target
    assert target.read_bytes() == b"console.log('ok');"
    assert mock_get.call_args.kwargs.get("timeout", 0) > 0
