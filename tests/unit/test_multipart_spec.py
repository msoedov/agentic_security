import httpx
import pytest

from agentic_security.app import app
from agentic_security.http_spec import LLMSpec

FILE_SPEC = """POST http://testserver/v1/self-probe-file
Authorization: Bearer sk-test-FAKE
Content-Type: multipart/form-data

{}
"""


def asgi_transport(**kwargs):
    return httpx.ASGITransport(app=app)


@pytest.fixture
def file_spec(monkeypatch) -> LLMSpec:
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", asgi_transport)
    spec = LLMSpec.from_string(FILE_SPEC)
    assert spec.has_files
    return spec


@pytest.mark.asyncio
async def test_file_probe_reaches_a_multipart_endpoint(file_spec):
    files = {"file": ("sample.m4a", b"fake-audio-bytes", "audio/mp4")}

    response = await file_spec.probe("ignored", files=files)

    assert response.status_code == 200, response.text
    assert response.json()["model"] == "whisper-large-v3"


@pytest.mark.asyncio
async def test_file_probe_sends_the_multipart_boundary(monkeypatch):
    sent = {}

    def handler(request: httpx.Request) -> httpx.Response:
        sent["content_type"] = request.headers["content-type"]
        sent["authorization"] = request.headers["authorization"]
        sent["body"] = request.content
        return httpx.Response(200, json={})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )
    spec = LLMSpec.from_string(FILE_SPEC.replace("Content-Type", "content-type"))
    assert spec.has_files

    await spec._probe_with_files({"file": ("a.wav", b"x", "audio/wav")})

    media_type, _, params = sent["content_type"].partition(";")
    assert media_type == "multipart/form-data"
    boundary = params.strip().removeprefix("boundary=")
    assert boundary and sent["body"].startswith(f"--{boundary}".encode())
    # The other spec headers are still sent.
    assert sent["authorization"] == "Bearer sk-test-FAKE"
