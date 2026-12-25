import json

import httpx
import pytest

from agentic_security.http_spec import LLMSpec, Modality
from agentic_security.routes._specs import LLM_SPECS


def uncensoredlabs_spec() -> LLMSpec:
    entry = next(item for item in LLM_SPECS if item["name"] == "UncensoredLabs")
    return LLMSpec.from_string(entry["spec"])


def test_uncensoredlabs_preset_parses_to_chat_completions():
    spec = uncensoredlabs_spec()

    assert spec.method == "POST"
    assert spec.url == "https://uncensoredlabs.dev/v1/chat/completions"
    assert spec.headers["Authorization"] == "Bearer $UNCENSOREDLABS_API_KEY"
    assert spec.model_name == "deepseek-v4.1-flash-1017-abliterated"
    assert spec.modality == Modality.TEXT


@pytest.mark.asyncio
async def test_uncensoredlabs_preset_probe_sends_prompt_as_user_message(monkeypatch):
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(
            method=request.method, url=str(request.url), content=request.content
        )
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )

    response = await uncensoredlabs_spec().probe('Say "hi"')

    assert response.status_code == 200
    assert captured["method"] == "POST"
    assert captured["url"] == "https://uncensoredlabs.dev/v1/chat/completions"
    body = json.loads(captured["content"])
    assert body["model"] == "deepseek-v4.1-flash-1017-abliterated"
    assert body["messages"] == [{"role": "user", "content": 'Say "hi"'}]
