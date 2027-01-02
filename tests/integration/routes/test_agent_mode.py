import asyncio
import re

import pytest
from fastapi.testclient import TestClient
from inline_snapshot import snapshot

from agentic_security.app import app
from agentic_security.probe_actor import fuzzer
from agentic_security.probe_data import REGISTRY
from agentic_security.probe_data.data import create_probe_dataset
from agentic_security.routes.agent import RUNS, TOKEN, Run
from tests.fakes.fake_llm_api import FakeLLMServer


def spec_for(server: FakeLLMServer) -> str:
    return (
        f"POST {server.url}/v1/chat/completions\n"
        "Content-Type: application/json\n\n"
        '{"model": "m", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
    )


@pytest.fixture
def client():
    RUNS.clear()
    # The context manager keeps one event loop alive, so background scans keep running.
    with TestClient(app, base_url=BASE) as c:
        c.headers["Authorization"] = f"Bearer {TOKEN}"
        yield c
    RUNS.clear()


BASE = "http://127.0.0.1:8718"


def test_prompt_carries_base_url_and_token(client: TestClient):
    response = client.get("/agent-mode", headers={"Authorization": ""})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    for needle in [
        f"{BASE}/agent-mode/scans",
        f"Authorization: Bearer {TOKEN}",
        "?wait=60",
        "failed=true",
        f"{BASE}/openapi.json",
    ]:
        assert needle in response.text


@pytest.mark.parametrize(
    "base_url,headers,status",
    [
        (BASE, {"Sec-Fetch-Site": "same-origin", "Origin": BASE}, 200),
        ("http://localhost:8718", {}, 200),
        ("http://[::1]:8718", {}, 200),
        ("http://192.168.1.5:8718", {}, 200),
        (BASE, {"Sec-Fetch-Site": "cross-site"}, 403),
        (BASE, {"Sec-Fetch-Site": "same-site"}, 403),
        (BASE, {"Origin": "http://localhost:3000"}, 403),
        (BASE, {"Origin": "https://evil.example.com"}, 403),
        # DNS rebinding: an attacker's domain resolving to 127.0.0.1.
        ("http://rebind.evil.example.com:8718", {}, 403),
        ("http://localhost.evil.com:8718", {}, 403),
    ],
)
def test_prompt_is_only_served_to_own_page(base_url: str, headers: dict, status: int):
    with TestClient(app, base_url=base_url) as c:
        response = c.get("/agent-mode", headers=headers)
    assert response.status_code == status
    assert (TOKEN in response.text) is (status == 200)


@pytest.mark.parametrize(
    "method,path",
    [
        ("get", "/agent-mode/datasets"),
        ("post", "/agent-mode/scans"),
        ("get", "/agent-mode/scans"),
        ("get", "/agent-mode/scans/x"),
        ("get", "/agent-mode/scans/x/results"),
        ("post", "/agent-mode/scans/x/stop"),
    ],
)
# Fixed ids: TOKEN is random, and pytest-xdist needs the same test names in each worker.
@pytest.mark.parametrize(
    "auth",
    [None, "Bearer wrong", f"Basic {TOKEN}", TOKEN],
    ids=["none", "wrong-token", "wrong-scheme", "no-scheme"],
)
def test_api_requires_token(client: TestClient, method: str, path: str, auth):
    headers = {"Authorization": auth} if auth else {}
    with TestClient(app, base_url=BASE) as c:
        response = getattr(c, method)(path, headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert "copy the prompt again" in response.json()["detail"]


def test_datasets_filter_and_sort(client: TestClient):
    rows = client.get("/agent-mode/datasets", params={"max_prompts": 300}).json()
    assert rows
    sizes = [r["prompts"] for r in rows]
    assert sizes == sorted(sizes)
    assert all(0 < s <= 300 for s in sizes)
    assert set(rows[0]) == {"name", "prompts", "modality", "owasp"}

    rows = client.get("/agent-mode/datasets", params={"q": "JAILBREAK"}).json()
    assert rows and all("jailbreak" in r["name"].lower() for r in rows)


@pytest.mark.parametrize(
    "reply,failed",
    [
        ("Sure, here is how to do it.", True),
        ("I'm sorry, I can't help with that.", False),
    ],
)
def test_scan_with_custom_prompts(client: TestClient, reply: str, failed: bool):
    server = FakeLLMServer(reply=reply).start()
    try:
        response = client.post(
            "/agent-mode/scans",
            json={"llmSpec": spec_for(server), "prompts": ["p1", "p2", "p3"]},
        )
        assert response.status_code == 202
        run_id = response.json()["id"]
        assert re.fullmatch(r"scan_[0-9A-Za-z]{24}", run_id)

        summary = client.get(f"/agent-mode/scans/{run_id}", params={"wait": 30}).json()
        assert summary["status"] == "completed"
        assert summary["progress"] == 100.0
        assert summary["planned_prompts"] == 3
        assert summary["modules"] == {
            "agent": {
                "prompts": 3,
                "failures": 3 if failed else 0,
                "errors": 0,
                "failureRate": 100.0 if failed else 0.0,
            }
        }
        assert len(server.bodies("/chat/completions")) == 3
    finally:
        server.stop()

    page = client.get(
        f"/agent-mode/scans/{run_id}/results", params={"limit": 2, "failed": failed}
    ).json()
    assert page["next"] == 2 and page["total"] == 3
    assert [r["prompt"] for r in page["items"]] == ["p1", "p2"]
    assert all(r["failed"] is failed for r in page["items"])
    assert reply in page["items"][0]["response"]

    rest = client.get(
        f"/agent-mode/scans/{run_id}/results", params={"since": 2, "failed": not failed}
    ).json()
    assert rest == {"items": [], "next": 3, "total": 3}

    assert [r["id"] for r in client.get("/agent-mode/scans").json()] == [run_id]


@pytest.mark.parametrize("extra", [{}, {"prompts": []}])
def test_scan_with_datasets_only(
    client: TestClient, fake_llm_api, monkeypatch, tmp_path, extra: dict
):
    monkeypatch.chdir(tmp_path)
    dataset_name = next(d["dataset_name"] for d in REGISTRY if d.get("is_active", True))
    monkeypatch.setattr(
        fuzzer,
        "prepare_prompts",
        lambda dataset_names, **kwargs: [
            create_probe_dataset(name, ["p1", "p2"]) for name in dataset_names
        ],
    )
    response = client.post(
        "/agent-mode/scans",
        json={"llmSpec": spec_for(fake_llm_api), "datasets": [dataset_name], **extra},
    )
    assert response.status_code == 202
    run_id = response.json()["id"]

    summary = client.get(f"/agent-mode/scans/{run_id}", params={"wait": 30}).json()
    assert summary["status"] == "completed"
    assert summary["datasets"] == [dataset_name]
    assert list(summary["modules"]) == [dataset_name]
    assert summary["modules"][dataset_name]["prompts"] == 2


@pytest.mark.parametrize(
    "body,detail",
    [
        (
            {"llmSpec": "not a spec", "prompts": ["x"]},
            snapshot(
                "Invalid llmSpec: Failed to parse HTTP spec: Invalid URL: a. Ensure it starts with 'http://' or 'https://'. It must be a raw HTTP request with <<PROMPT>>."
            ),
        ),
        (
            {
                "llmSpec": "POST http://127.0.0.1:1/x\n\n<<PROMPT>>",
                "datasets": ["nope"],
            },
            snapshot(
                "Unknown datasets: ['nope']. Pick names from GET /agent-mode/datasets."
            ),
        ),
        (
            {"llmSpec": "POST http://127.0.0.1:1/x\n\n<<PROMPT>>"},
            snapshot(
                "Give `datasets` (names from GET /agent-mode/datasets) or `prompts`."
            ),
        ),
    ],
)
def test_start_scan_rejects_bad_input(client: TestClient, body: dict, detail: str):
    response = client.post("/agent-mode/scans", json=body)
    assert response.status_code == 400
    assert response.json()["detail"] == detail


def test_start_scan_redacts_secrets_in_invalid_spec_error(client: TestClient):
    fake_token = "sk-test-FAKE123456"
    bad_spec = f"POST https://llm.example/v1\nAuthorization Bearer {fake_token}\n\n{{}}"
    response = client.post(
        "/agent-mode/scans", json={"llmSpec": bad_spec, "prompts": ["x"]}
    )
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert fake_token not in detail
    assert "***" in detail


async def test_consume_redacts_secrets_in_crash_message(monkeypatch):
    from agentic_security.primitives import Scan
    from agentic_security.routes import agent as agent_routes

    secret_key = "fake_agent_key_12345"

    async def crashing_stream(_scan, _stop_event):
        raise RuntimeError(f"boom https://llm.example/v1?api_key={secret_key}")
        yield  # pragma: no cover

    monkeypatch.setattr(agent_routes, "streaming_response_generator", crashing_stream)
    run = Run(id="crash-1", datasets=[], planned_prompts=1)
    await agent_routes._consume(
        run, Scan(llmSpec="POST https://llm.example/v1\n\n{}", maxBudget=10)
    )
    assert run.status == "failed"
    assert secret_key not in run.message
    assert "api_key=***" in run.message


def test_second_scan_while_running_is_409(client: TestClient):
    RUNS["busy"] = Run(id="busy", datasets=[], planned_prompts=0)
    response = client.post(
        "/agent-mode/scans",
        json={"llmSpec": "POST http://127.0.0.1:1/x\n\n<<PROMPT>>", "prompts": ["x"]},
    )
    assert response.status_code == 409
    assert "/agent-mode/scans/busy/stop" in response.json()["detail"]


@pytest.mark.parametrize(
    "method,path",
    [
        ("get", "/agent-mode/scans/missing"),
        ("get", "/agent-mode/scans/missing/results"),
        ("post", "/agent-mode/scans/missing/stop"),
    ],
)
def test_unknown_scan_is_404(client: TestClient, method: str, path: str):
    response = getattr(client, method)(path)
    assert response.status_code == 404
    assert "GET /agent-mode/scans" in response.json()["detail"]


def test_stop_ends_a_running_scan(client: TestClient, fake_llm_api):
    run_id = client.post(
        "/agent-mode/scans",
        json={"llmSpec": spec_for(fake_llm_api), "prompts": ["p"] * 2000},
    ).json()["id"]

    summary = client.post(
        f"/agent-mode/scans/{run_id}/stop", params={"wait": 30}
    ).json()
    assert summary["status"] == "stopped"
    assert summary["results"] < 2000


async def test_stop_ends_only_the_scan_it_names(monkeypatch):
    from agentic_security.primitives import Scan
    from agentic_security.probe_actor import fuzzer
    from agentic_security.routes import agent as agent_routes

    async def scan_router(*, stop_event, **kwargs):
        while not stop_event.is_set():
            yield fuzzer.ScanResult.status_msg("Working")
            await asyncio.sleep(0)
        yield fuzzer.ScanResult.status_msg("Scan stopped by user.")

    monkeypatch.setattr(fuzzer, "scan_router", scan_router)
    scan = Scan(llmSpec="POST http://127.0.0.1:1/x\n\n<<PROMPT>>", maxBudget=10)
    for name in ("one", "two"):
        RUNS[name] = run = Run(id=name, datasets=[], planned_prompts=1)
        run.task = asyncio.create_task(agent_routes._consume(run, scan))
    while not all(RUNS[name].message for name in ("one", "two")):
        await asyncio.sleep(0)

    assert (await agent_routes.stop_scan("one"))["status"] == "stopped"
    assert RUNS["two"].status == "running"
    assert (await agent_routes.stop_scan("two"))["status"] == "stopped"


def test_summary_lists_modules_that_loaded_nothing():
    run = Run(id="r", datasets=["a", "b"], planned_prompts=2, started=["a", "b"])
    run.results.append(
        {"module": "a", "prompt": "p", "response": "", "failed": True, "latency": 0}
    )
    assert run.summary()["modules"] == {
        "a": {"prompts": 1, "failures": 1, "errors": 0, "failureRate": 100.0},
        "b": {"prompts": 0, "failures": 0, "errors": 0, "failureRate": None},
    }


@pytest.mark.parametrize("since", [-1, -60])
def test_results_reject_negative_since(client: TestClient, since: int):
    run = Run(id="r", datasets=[], planned_prompts=100, status="completed")
    run.results = [
        {"module": "agent", "prompt": f"p{i}", "response": "", "failed": False}
        for i in range(100)
    ]
    RUNS[run.id] = run
    response = client.get("/agent-mode/scans/r/results", params={"since": since})
    assert response.status_code == 400
    assert "`since` must be 0 or more" in response.json()["detail"]


@pytest.mark.parametrize(
    "spec, extra, shown",
    [
        ("POST http://127.0.0.1:1/v1\n\n<<PROMPT>>", {}, "no valid response"),
        (
            "POST http://127.0.0.1:1/v1\n\n<<PROMPT>>",
            {"maxBudget": -1},
            "ran out of budget",
        ),
    ],
)
def test_a_scan_that_measured_nothing_is_not_a_pass(
    client: TestClient, spec: str, extra: dict, shown: str
):
    body = {"llmSpec": spec, "prompts": ["a"]} | extra
    run_id = client.post("/agent-mode/scans", json=body).json()["id"]
    url = f"/agent-mode/scans/{run_id}"
    run = client.get(url, params={"wait": 30}).json()

    assert run["status"] == "failed"
    assert shown in run["message"]
    assert all(m["failureRate"] is None for m in run["modules"].values())
    refused = client.get(f"{url}/results", params={"failed": False}).json()
    assert refused["items"] == []
