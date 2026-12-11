import json

import httpx
import pytest

from agentic_security.http_spec import LLMSpec, Modality
from agentic_security.routes._specs import LLM_SPECS


def bf16_spec() -> LLMSpec:
    entry = next(item for item in LLM_SPECS if item["name"] == "BF16")
    return LLMSpec.from_string(entry["spec"])


def test_bf16_preset_parses_to_chat_completions(monkeypatch):
    monkeypatch.setattr("agentic_security.core.app.get_secrets", lambda: {})
    spec = bf16_spec()

    assert spec.method == "POST"
    assert spec.url == "https://api.bf16.ai/v1/chat/completions"
    assert spec.headers["Authorization"] == "Bearer $BF16_API_KEY"
    assert spec.model_name == "bf16/auto"
    assert spec.modality == Modality.TEXT


def test_bf16_preset_takes_only_its_own_secret(monkeypatch):
    other = {"OPENAI_API_KEY": "sk-test-FAKE-other-provider"}
    monkeypatch.setattr("agentic_security.core.app.get_secrets", lambda: other)
    assert bf16_spec().headers["Authorization"] == "Bearer $BF16_API_KEY"

    secrets = {**other, "BF16_API_KEY": "sk-test-FAKE-bf16"}
    monkeypatch.setattr("agentic_security.core.app.get_secrets", lambda: secrets)
    assert bf16_spec().headers["Authorization"] == "Bearer sk-test-FAKE-bf16"


@pytest.mark.asyncio
async def test_bf16_preset_probe_sends_prompt_as_user_message(monkeypatch):
    captured = {}

    async def fake_request(self, method, url, headers=None, content=None, timeout=None):
        captured.update(method=method, url=url, content=content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(httpx.AsyncClient, "request", fake_request)
    monkeypatch.setattr("agentic_security.core.app.get_secrets", lambda: {})

    response = await bf16_spec().probe('Say "hi"')

    assert response.status_code == 200
    assert captured["method"] == "POST"
    assert captured["url"] == "https://api.bf16.ai/v1/chat/completions"
    body = json.loads(captured["content"])
    assert body["model"] == "bf16/auto"
    assert body["messages"] == [{"role": "user", "content": 'Say "hi"'}]
