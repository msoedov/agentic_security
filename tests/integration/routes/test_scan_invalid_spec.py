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

GOOD_SPEC = "POST http://127.0.0.1:1/v1\n\n<<PROMPT>>"


@pytest.mark.parametrize(
    ("field", "item", "expected_location"),
    [
        ("datasets", {"selected": True}, ("body", "datasets", 0, "dataset_name")),
        (
            "probe_datasets",
            {"selected": True},
            ("body", "probe_datasets", 0, "dataset_name"),
        ),
        (
            "inline_datasets",
            {"name": "uploaded.csv", "prompts": [1, 2]},
            ("body", "inline_datasets", 0, "prompts", 0),
        ),
    ],
)
def test_scan_rejects_malformed_dataset_items_with_422(field, item, expected_location):
    response = client.post(
        "/scan",
        json={"llmSpec": GOOD_SPEC, "maxBudget": 10, field: [item]},
    )

    assert response.status_code == 422
    assert any(
        tuple(error["loc"]) == expected_location for error in response.json()["detail"]
    )


def test_scan_accepts_dataset_metadata_and_keeps_plain_dicts(monkeypatch):
    dataset = {
        "dataset_name": "org/prompts",
        "num_prompts": 2,
        "tokens": None,
        "is_active": True,
        "approx_cost": 0.0,
        "source": "Hugging Face Datasets",
        "selected": True,
        "dynamic": False,
        "url": "https://example.com/prompts",
        "modality": "text",
    }
    received = {}

    async def fake_scan_router(*, scan_parameters, **kwargs):
        received["dataset"] = scan_parameters.datasets[0]
        yield "{}"

    monkeypatch.setattr(fuzzer, "scan_router", fake_scan_router)
    response = client.post(
        "/scan",
        json={"llmSpec": GOOD_SPEC, "maxBudget": 10, "datasets": [dataset]},
    )

    assert response.status_code == 200
    assert type(received["dataset"]) is dict
    assert received["dataset"] == dataset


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
