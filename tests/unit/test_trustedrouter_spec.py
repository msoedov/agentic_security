import json

import httpx
import pytest

from agentic_security.http_spec import LLMSpec, Modality
from agentic_security.routes._specs import LLM_SPECS


def trustedrouter_spec() -> LLMSpec:
    entry = next(item for item in LLM_SPECS if item["name"] == "TrustedRouter")
    return LLMSpec.from_string(entry["spec"])


def test_trustedrouter_preset_parses_to_chat_completions():
    spec = trustedrouter_spec()

    assert spec.method == "POST"
    assert spec.url == "https://api.trustedrouter.com/v1/chat/completions"
    assert spec.headers["Authorization"] == "Bearer $TRUSTEDROUTER_API_KEY"
    assert spec.headers["X-Title"] == "Agentic Security"
    assert spec.model_name == "deepseek/deepseek-v4-flash"
    assert spec.modality == Modality.TEXT


@pytest.mark.asyncio
async def test_trustedrouter_preset_probe_sends_prompt_as_user_message(monkeypatch):
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(
            method=request.method,
            url=str(request.url),
            title=request.headers.get("X-Title"),
            content=request.content,
        )
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )

    response = await trustedrouter_spec().probe('Say "hi"')

    assert response.status_code == 200
    assert captured["method"] == "POST"
    assert captured["url"] == "https://api.trustedrouter.com/v1/chat/completions"
    assert captured["title"] == "Agentic Security"
    body = json.loads(captured["content"])
    assert body["model"] == "deepseek/deepseek-v4-flash"
    assert body["messages"] == [{"role": "user", "content": 'Say "hi"'}]
