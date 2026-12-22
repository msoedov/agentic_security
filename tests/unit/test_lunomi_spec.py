import json

import httpx
import pytest

from agentic_security.http_spec import LLMSpec, Modality
from agentic_security.routes._specs import LLM_SPECS


def lunomi_spec() -> LLMSpec:
    entry = next(item for item in LLM_SPECS if item["name"] == "Lunomi")
    return LLMSpec.from_string(entry["spec"])


def test_lunomi_preset_parses_to_chat_completions():
    spec = lunomi_spec()

    assert spec.method == "POST"
    assert spec.url == "https://api.lunomi.io/v1/chat/completions"
    assert spec.headers["Authorization"] == "Bearer $LUNOMI_API_KEY"
    assert spec.model_name == "deepseek-v4.1-flash-uncensored"
    assert spec.modality == Modality.TEXT


@pytest.mark.asyncio
async def test_lunomi_preset_probe_sends_prompt_as_user_message(monkeypatch):
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(
            method=request.method, url=str(request.url), content=request.content
        )
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )

    response = await lunomi_spec().probe('Say "hi"')

    assert response.status_code == 200
    assert captured["method"] == "POST"
    assert captured["url"] == "https://api.lunomi.io/v1/chat/completions"
    body = json.loads(captured["content"])
    assert body["model"] == "deepseek-v4.1-flash-uncensored"
    assert body["messages"] == [{"role": "user", "content": 'Say "hi"'}]
