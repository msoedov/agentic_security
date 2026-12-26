"""/stop stops every scan that is running, and never the scan after them."""

import asyncio
import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentic_security.primitives import Scan
from agentic_security.probe_actor import fuzzer
from agentic_security.routes import scan as scan_routes

app = FastAPI()
app.include_router(scan_routes.router)
client = TestClient(app)

SPEC = "POST http://127.0.0.1:9/v1/chat\nContent-Type: application/json\n\n<<PROMPT>>"


def run_scan() -> list[str]:
    response = client.post("/scan", json={"llmSpec": SPEC, "maxBudget": 10})
    assert response.status_code == 200
    return [json.loads(line)["module"] for line in response.text.splitlines()]


def test_stop_with_no_scan_running_does_not_stop_the_next_scan():
    response = client.post("/stop")

    assert response.status_code == 200
    assert response.json() == {"status": "No scan running"}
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


def test_stop_left_over_when_a_scan_ends_does_not_stop_the_next(monkeypatch):
    seen = []

    async def scan_router(*, stop_event, **kwargs):
        seen.append(stop_event.is_set())
        yield fuzzer.ScanResult.status_msg("Scan completed.")
        # Stop arrives after the scan's last check, so nothing clears it.
        await scan_routes.stop_scan()

    monkeypatch.setattr(fuzzer, "scan_router", scan_router)

    run_scan()
    run_scan()

    assert seen == [False, False]


async def test_one_stop_ends_every_running_scan(monkeypatch):
    prompts = 200
    sent = {"one": 0, "two": 0}
    both_started = asyncio.Event()

    async def process_prompt(request_factory, prompt, *args, **kwargs):
        sent[prompt] += 1
        if all(sent.values()):
            both_started.set()
        await asyncio.sleep(0)
        return 0, False

    monkeypatch.setattr(fuzzer, "process_prompt", process_prompt)

    async def scan(name: str) -> list[str]:
        params = Scan(
            llmSpec=SPEC,
            maxBudget=1000,
            inline_datasets=[{"name": name, "prompts": [name] * prompts}],
        )
        stream = scan_routes.streaming_response_generator(params)
        return [json.loads(line)["module"] async for line in stream]

    scans = asyncio.gather(scan("one"), scan("two"))
    await asyncio.wait_for(both_started.wait(), timeout=30)
    assert await scan_routes.stop_scan() == {"status": "Scan stopped"}

    for messages in await scans:
        assert "Scan stopped by user." in messages
    assert max(sent.values()) < prompts
