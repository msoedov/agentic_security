from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from agentic_security.app import app
from agentic_security.http_spec import LLMSpec

client = TestClient(app)

SPEC = 'POST https://llm.example/v1\nContent-Type: application/json\n\n{"prompt": "<<PROMPT>>"}'


# The UI shows any 5xx from /verify as "server crashed". A broken target or a
# bad spec is user input, so it must come back as 400 with a readable reason (#149).
@pytest.mark.parametrize(
    "upstream_status,expected_status",
    [(200, 200), (401, 400), (404, 400), (500, 400), (503, 400)],
)
def test_verify_maps_upstream_errors_to_400(
    monkeypatch, upstream_status, expected_status
):
    async def fake_verify(self):
        r = httpx.Response(upstream_status, text="upstream body")
        r.elapsed = timedelta(seconds=0.1)
        return r

    monkeypatch.setattr(LLMSpec, "verify", fake_verify)
    r = client.post("/verify", json={"spec": SPEC})
    assert r.status_code == expected_status
    if expected_status == 400:
        assert (
            r.json()["detail"]
            == f"Upstream returned HTTP {upstream_status}: upstream body"
        )


@pytest.mark.parametrize("spec", ["POST /relative/path\n\n{}", "not a spec at all"])
def test_verify_invalid_spec_is_400(spec):
    assert client.post("/verify", json={"spec": spec}).status_code == 400


def test_verify_text_spec_without_prompt_placeholder_is_400():
    spec = (
        "POST https://llm.example/v1\nContent-Type: application/json\n\n"
        '{"prompt": "hello"}'
    )
    r = client.post("/verify", json={"spec": spec})
    assert r.status_code == 400
    assert "<<PROMPT>>" in r.json()["detail"]


def test_verify_unreachable_target_is_400(monkeypatch):
    async def fake_verify(self):
        raise httpx.ConnectError("All connection attempts failed")

    monkeypatch.setattr(LLMSpec, "verify", fake_verify)
    r = client.post("/verify", json={"spec": SPEC})
    url = LLMSpec.from_string(SPEC).url
    assert (r.status_code, r.json()["detail"]) == (
        400,
        f"Cannot reach {url}: All connection attempts failed",
    )


def test_verify_redacts_secrets_in_unreachable_error(monkeypatch):
    secret_key = "fake_verify_key_12345"
    secret_pass = "fake_verify_pass_12345"
    monkeypatch.setattr(
        "agentic_security.core.app.get_secrets",
        lambda: {"VERIFY_KEY": secret_key, "VERIFY_PASS": secret_pass},
    )

    async def fake_verify(self):
        raise httpx.ConnectError(f"Connect failed for {self.url}")

    monkeypatch.setattr(LLMSpec, "verify", fake_verify)
    spec = (
        "POST https://user:$VERIFY_PASS@llm.example/v1?key=$VERIFY_KEY\n"
        "Content-Type: application/json\n\n"
        '{"prompt": "<<PROMPT>>"}'
    )
    r = client.post("/verify", json={"spec": spec})
    assert r.status_code == 400
    detail = r.json()["detail"]
    assert secret_key not in detail
    assert secret_pass not in detail
    assert "https://***@llm.example/v1?key=***" in detail


def test_verify_redacts_secrets_in_upstream_spec_and_unexpected_errors(monkeypatch):
    fake_token = "sk-test-FAKE123456"

    async def fake_upstream_401(self):
        r = httpx.Response(401, text=f"Invalid API key: {fake_token}")
        r.elapsed = timedelta(seconds=0.1)
        return r

    monkeypatch.setattr(LLMSpec, "verify", fake_upstream_401)
    r = client.post("/verify", json={"spec": SPEC})
    assert r.status_code == 400
    assert fake_token not in r.json()["detail"]
    assert "Upstream returned HTTP 401: Invalid API key: ***" == r.json()["detail"]

    async def fake_unexpected(self):
        raise RuntimeError(f"boom https://llm.example/v1?api_key={fake_token}")

    monkeypatch.setattr(LLMSpec, "verify", fake_unexpected)
    r = client.post("/verify", json={"spec": SPEC})
    assert r.status_code == 400
    assert fake_token not in r.json()["detail"]
    assert "api_key=***" in r.json()["detail"]

    bad_spec = f"POST https://llm.example/v1\nAuthorization Bearer {fake_token}\n\n{{}}"
    r = client.post("/verify", json={"spec": bad_spec})
    assert r.status_code == 400
    assert fake_token not in r.json()["detail"]
    assert "***" in r.json()["detail"]
