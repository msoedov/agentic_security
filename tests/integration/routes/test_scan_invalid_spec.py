"""/scan and /scan-csv answer 400, not 500, when the llmSpec does not parse."""

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentic_security.probe_actor import fuzzer
from agentic_security.routes.scan import router

app = FastAPI()
app.include_router(router)
client = TestClient(app, raise_server_exceptions=False)

# A request line whose URL has no scheme, as when a user pastes a path.
BAD_SPEC = "POST /v1/chat/completions\nContent-Type: application/json\n\n{}"


@pytest.fixture(autouse=True)
def no_scan(monkeypatch):
    """Fail the test if a scan starts for a spec that should be rejected."""

    def scan_router(*args, **kwargs):
        raise AssertionError("scan started for an invalid spec")

    monkeypatch.setattr(fuzzer, "scan_router", scan_router)


def test_scan_rejects_an_invalid_spec_with_400():
    response = client.post(
        "/scan", json={"llmSpec": BAD_SPEC, "maxBudget": 10, "datasets": []}
    )

    assert response.status_code == 400
    assert "Invalid URL" in response.json()["detail"]


def test_scan_rejects_an_empty_spec_with_400():
    response = client.post("/scan", json={"llmSpec": "", "maxBudget": 10})

    assert response.status_code == 400
    assert "empty" in response.json()["detail"]


def test_scan_redacts_secrets_in_invalid_spec_error():
    fake_token = "sk-test-FAKE123456"
    bad_spec = f"POST https://llm.example/v1\nAuthorization Bearer {fake_token}\n\n{{}}"
    response = client.post(
        "/scan", json={"llmSpec": bad_spec, "maxBudget": 10, "datasets": []}
    )

    assert response.status_code == 400
    detail = response.json()["detail"]
    assert fake_token not in detail
    assert "***" in detail


def test_scan_csv_rejects_an_invalid_spec_with_400():
    response = client.post(
        "/scan-csv",
        files={
            "file": ("prompts.csv", "prompt\nhello\n", "text/csv"),
            "llmSpec": ("spec.txt", BAD_SPEC, "text/plain"),
        },
    )

    assert response.status_code == 400
    assert "Invalid URL" in response.json()["detail"]


def test_scan_csv_rejects_non_utf8_spec_with_400():
    response = client.post(
        "/scan-csv",
        files={
            "file": ("prompts.csv", "prompt\nhello\n", "text/csv"),
            "llmSpec": (
                "spec.txt",
                b"\xff\xfePOST http://127.0.0.1:1/v1",
                "text/plain",
            ),
        },
    )

    assert response.status_code == 400
    assert "UTF-8" in response.json()["detail"]


def test_scan_csv_strips_utf8_bom_from_spec(monkeypatch):
    captured = {}

    async def fake_scan_router(*, request_factory, **kwargs):
        captured["spec"] = request_factory
        yield '{"status": true, "module": "Scan completed.", "tokens": 0, "cost": 0, "progress": 0, "failureRate": 0}'

    monkeypatch.setattr(fuzzer, "scan_router", fake_scan_router)
    bom_spec = (
        b"\xef\xbb\xbfPOST https://llm.example/v1\n"
        b"Content-Type: application/json\n\n"
        b'{"prompt": "<<PROMPT>>"}'
    )
    response = client.post(
        "/scan-csv",
        files={
            "file": ("prompts.csv", "prompt\nhello\n", "text/csv"),
            "llmSpec": ("spec.txt", bom_spec, "text/plain"),
        },
    )

    assert response.status_code == 200
    assert captured["spec"].method == "POST"
