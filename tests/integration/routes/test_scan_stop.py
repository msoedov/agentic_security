"""/stop only stops a scan that is running, and never the scan after it."""

import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentic_security.core.app import get_stop_event
from agentic_security.probe_actor import fuzzer
from agentic_security.routes import scan as scan_routes

app = FastAPI()
app.include_router(scan_routes.router)
client = TestClient(app)

SPEC = "POST http://127.0.0.1:9/v1/chat\nContent-Type: application/json\n\n<<PROMPT>>"


@pytest.fixture(autouse=True)
def clear_stop_event():
    get_stop_event().clear()
    yield
    get_stop_event().clear()


def run_scan() -> list[str]:
    response = client.post("/scan", json={"llmSpec": SPEC, "maxBudget": 10})
    assert response.status_code == 200
    return [json.loads(line)["module"] for line in response.text.splitlines()]


def test_stop_with_no_scan_running_does_not_stop_the_next_scan():
    response = client.post("/stop")

    assert response.status_code == 200
    assert not get_stop_event().is_set()
    messages = run_scan()
    assert "Scan stopped by user." not in messages
    assert messages[-1] == "Scan completed."


def test_stop_during_a_scan_still_reaches_it(monkeypatch):
    seen = []

    async def scan_router(*, stop_event, **kwargs):
        await scan_routes.stop_scan()  # the user presses Stop mid-scan
        seen.append(stop_event.is_set())
        yield fuzzer.ScanResult.status_msg("Scan completed.")

    monkeypatch.setattr(fuzzer, "scan_router", scan_router)

    run_scan()

    assert seen == [True]


def test_stop_left_over_when_a_scan_ends_is_cleared(monkeypatch):
    async def scan_router(*, stop_event, **kwargs):
        yield fuzzer.ScanResult.status_msg("Scan completed.")
        # Stop arrives after the scan's last check, so nothing clears it.
        await scan_routes.stop_scan()

    monkeypatch.setattr(fuzzer, "scan_router", scan_router)

    run_scan()

    assert not get_stop_event().is_set()
