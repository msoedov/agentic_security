from fastapi.testclient import TestClient

from agentic_security.app import app


def test_scan_rejects_malformed_inline_datasets():
    r = TestClient(app).post(
        "/scan",
        json={
            "llmSpec": "POST http://127.0.0.1:1/v1\n\n<<PROMPT>>",
            "maxBudget": 1000,
            "inline_datasets": [{"name": "a", "prompts": [1, 2]}],
        },
    )
    assert r.status_code == 422
    locs = [e["loc"] for e in r.json()["detail"]]
    assert ["body", "inline_datasets", 0, "prompts", 0] in locs


def test_scan_rejects_datasets_missing_dataset_name():
    r = TestClient(app).post(
        "/scan",
        json={
            "llmSpec": "POST http://127.0.0.1:1/v1\n\n<<PROMPT>>",
            "maxBudget": 1000,
            "datasets": [{"selected": True}],
        },
    )
    assert r.status_code == 422
    locs = [e["loc"] for e in r.json()["detail"]]
    assert ["body", "datasets", 0, "dataset_name"] in locs


def test_scan_rejects_empty_inline_prompts():
    r = TestClient(app).post(
        "/scan",
        json={
            "llmSpec": "POST http://127.0.0.1:1/v1\n\n<<PROMPT>>",
            "maxBudget": 1000,
            "inline_datasets": [{"name": "a", "prompts": []}],
        },
    )
    assert r.status_code == 422
    locs = [e["loc"] for e in r.json()["detail"]]
    assert ["body", "inline_datasets", 0, "prompts"] in locs
