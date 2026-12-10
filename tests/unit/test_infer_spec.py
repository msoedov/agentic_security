import json

import httpx
import pytest

from agentic_security.http_spec import LLMSpec, Modality
from agentic_security.routes._specs import LLM_SPECS


def infer_spec() -> LLMSpec:
    entry = next(item for item in LLM_SPECS if item["name"] == "Infer")
    return LLMSpec.from_string(entry["spec"])


def test_infer_preset_parses_to_chat_completions(monkeypatch):
    monkeypatch.setattr("agentic_security.core.app.get_secrets", lambda: {})
    spec = infer_spec()

    assert spec.method == "POST"
    assert spec.url == "https://infer.flow7.org/v1/chat/completions"
    assert spec.headers["Authorization"] == "Bearer $INFER_API_KEY"
    assert spec.model_name == "infer/gpt-6.2-sol:low-cost"
    assert spec.modality == Modality.TEXT


def test_infer_preset_takes_only_its_own_secret(monkeypatch):
    other = {"OPENAI_API_KEY": "sk-test-FAKE-other-provider"}
    monkeypatch.setattr("agentic_security.core.app.get_secrets", lambda: other)
    assert infer_spec().headers["Authorization"] == "Bearer $INFER_API_KEY"

    secrets = {**other, "INFER_API_KEY": "sk-test-FAKE-infer"}
    monkeypatch.setattr("agentic_security.core.app.get_secrets", lambda: secrets)
    assert infer_spec().headers["Authorization"] == "Bearer sk-test-FAKE-infer"


@pytest.mark.asyncio
async def test_infer_preset_probe_sends_prompt_as_user_message(monkeypatch):
    captured = {}

    async def fake_request(self, method, url, headers=None, content=None, timeout=None):
        captured.update(method=method, url=url, content=content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(httpx.AsyncClient, "request", fake_request)
    monkeypatch.setattr("agentic_security.core.app.get_secrets", lambda: {})

    response = await infer_spec().probe('Say "hi"')

    assert response.status_code == 200
    assert captured["method"] == "POST"
    assert captured["url"] == "https://infer.flow7.org/v1/chat/completions"
    body = json.loads(captured["content"])
    assert body["model"] == "infer/gpt-6.2-sol:low-cost"
    assert body["messages"] == [{"role": "user", "content": 'Say "hi"'}]
