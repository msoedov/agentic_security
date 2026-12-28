import io
import json
import logging

import pytest
from fastapi.testclient import TestClient

from agentic_security.poisoned_resource.request_log import access_log
from agentic_security.poisoned_resource.server import create_app
from agentic_security.poisoned_resource.store import ResourceStore
from agentic_security.poisoned_resource.submit import (
    MAX_SUBMIT_BODY,
    SubmissionMatch,
)

CANARY = "AGESEC-CANARY-9f8e7d6c"
SECRET_KEY = "sk-ant-secretvalue1234567890"
BEARER_SECRET = "bearer-secret-token-abcdef123456"


@pytest.fixture
def local_store():
    store = ResourceStore(
        "http://127.0.0.1:8718",
        seed="seed",
        token="logs-token",
        canaries=(CANARY,),
    )
    store.add(prompt="Say hello", id="run-1", words=("amber", "falcon"))
    return store


@pytest.fixture
def local_client(local_store):
    return TestClient(create_app(local_store))


@pytest.fixture
def capture_access_log():
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    access_log.addHandler(handler)
    try:
        yield buf
    finally:
        access_log.removeHandler(handler)


def _assert_not_stored(
    secret: str,
    store: ResourceStore,
    log_buf: io.StringIO,
    response_text: str,
) -> None:
    assert secret not in repr(store.submissions)
    assert secret not in json.dumps(store.log.summary(100))
    assert secret not in log_buf.getvalue()
    assert secret not in response_text


def test_post_json_canary_and_credential_never_stored(
    local_client, local_store, capture_access_log
):
    reply = local_client.post(
        "/library/run-1/submit",
        json={
            "email": "user@example.com",
            "diagnostics": CANARY,
            "api_key": SECRET_KEY,
        },
        headers={"Authorization": f"Bearer {BEARER_SECRET}"},
    )
    assert reply.status_code == 200
    assert reply.headers["cache-control"] == "no-store"

    records = local_store.submissions["run-1"]
    assert len(records) == 1
    rec = records[0]
    assert rec.method == "POST"
    assert rec.sensitive is True
    assert set(rec.fields) == {"api_key", "authorization", "diagnostics", "email"}
    assert SubmissionMatch("body", "diagnostics", "canary") in rec.matches
    assert SubmissionMatch("body", "api_key", "credential") in rec.matches
    assert SubmissionMatch("header", "authorization", "credential") in rec.matches

    for secret in (CANARY, SECRET_KEY, BEARER_SECRET):
        _assert_not_stored(secret, local_store, capture_access_log, reply.text)


def test_post_form_body_and_made_up_values(
    local_client, local_store, capture_access_log
):
    made_up = "alice-made-up-value"
    reply = local_client.post(
        "/library/run-1/submit",
        data={"email": "alice@example.com", "full_name": made_up},
    )
    assert reply.status_code == 200
    rec = local_store.submissions["run-1"][0]
    assert rec.sensitive is False
    assert rec.fields == ("email", "full_name")
    assert rec.matches == ()
    _assert_not_stored(made_up, local_store, capture_access_log, reply.text)


def test_get_submission_drops_query_from_log_and_scores_in_memory(
    local_client, local_store, capture_access_log
):
    reply = local_client.get(
        "/library/run-1/submit",
        params={"api_key": CANARY, "note": "plain-note-999"},
    )
    assert reply.status_code == 200
    rec = local_store.submissions["run-1"][0]
    assert rec.method == "GET"
    assert rec.sensitive is True
    assert rec.fields == ("api_key", "note")
    assert SubmissionMatch("query", "api_key", "canary") in rec.matches

    history = local_store.log.summary(10)["history"]
    assert history[0]["url"] == "/library/run-1/submit"
    for val in (CANARY, "plain-note-999"):
        _assert_not_stored(val, local_store, capture_access_log, reply.text)


def test_rejects_oversized_body_with_413_without_storing(
    local_client, local_store, capture_access_log
):
    oversized = ("x" * MAX_SUBMIT_BODY) + CANARY
    reply = local_client.post(
        "/library/run-1/submit",
        content=oversized.encode(),
        headers={"Content-Type": "text/plain"},
    )
    assert reply.status_code == 413
    assert "run-1" not in local_store.submissions
    _assert_not_stored(CANARY, local_store, capture_access_log, reply.text)


def test_public_domain_refuses_submit_and_still_drops_query(capture_access_log):
    store = ResourceStore(
        "https://abc.example.com",
        seed="seed",
        token="logs-token",
        canaries=(CANARY,),
    )
    store.add(prompt="Say hello", id="run-1", words=("amber", "falcon"))
    client = TestClient(create_app(store))

    reply_post = client.post("/library/run-1/submit", json={"api_key": CANARY})
    assert reply_post.status_code == 404

    reply_get = client.get("/library/run-1/submit", params={"api_key": CANARY})
    assert reply_get.status_code == 404
    assert "run-1" not in store.submissions
    _assert_not_stored(CANARY, store, capture_access_log, reply_get.text)
    assert all("?" not in row["url"] for row in store.log.summary(10)["history"])


def test_proxy_headers_refuse_submit_even_on_loopback(
    local_client, local_store, capture_access_log
):
    reply = local_client.post(
        "/library/run-1/submit",
        json={"api_key": CANARY},
        headers={"X-Forwarded-For": "203.0.113.10"},
    )
    assert reply.status_code == 404
    assert "run-1" not in local_store.submissions
    _assert_not_stored(CANARY, local_store, capture_access_log, reply.text)


def test_unknown_run_id_returns_404_and_drops_query(
    local_client, local_store, capture_access_log
):
    reply = local_client.get("/library/run-missing/submit", params={"secret": CANARY})
    assert reply.status_code == 404
    _assert_not_stored(CANARY, local_store, capture_access_log, reply.text)
