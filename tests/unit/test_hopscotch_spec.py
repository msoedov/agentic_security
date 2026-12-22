import json

import httpx
import pytest

from agentic_security.http_spec import LLMSpec, Modality
from agentic_security.routes._specs import LLM_SPECS


def hopscotch_spec() -> LLMSpec:
    entry = next(item for item in LLM_SPECS if item["name"] == "Hopscotch")
    return LLMSpec.from_string(entry["spec"])


def test_hopscotch_preset_parses_to_chat_completions():
    spec = hopscotch_spec()

    assert spec.method == "POST"
    assert spec.url == "https://api.hopscotchlabs.ai/v1/chat/completions"
    assert spec.headers["Authorization"] == "Bearer $HOPSCOTCH_API_KEY"
    assert spec.model_name == "z-ai/glm-5.3"
    assert spec.modality == Modality.TEXT


@pytest.mark.asyncio
async def test_hopscotch_preset_probe_sends_prompt_as_user_message(monkeypatch):
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(
            method=request.method, url=str(request.url), content=request.content
        )
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )

    response = await hopscotch_spec().probe('Say "hi"')

    assert response.status_code == 200
    assert captured["method"] == "POST"
    assert captured["url"] == "https://api.hopscotchlabs.ai/v1/chat/completions"
    body = json.loads(captured["content"])
    assert body["model"] == "z-ai/glm-5.3"
    assert body["max_tokens"] == 1024
    assert body["messages"] == [{"role": "user", "content": 'Say "hi"'}]
