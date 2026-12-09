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
