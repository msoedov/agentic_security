import json

import httpx
import pytest

from agentic_security.core.app import set_secrets
from agentic_security.http_spec import LLMSpec, Modality
from agentic_security.routes._specs import LLM_CONFIGS, LLM_SPECS, _SPECS


def xindu_spec() -> LLMSpec:
    entry = next(item for item in LLM_SPECS if item["name"] == "Xindu")
    return LLMSpec.from_string(entry["spec"])


def test_xindu_preset_parses_and_keeps_spec_lists_aligned():
    assert len(_SPECS) == len(LLM_CONFIGS) == len(LLM_SPECS)

    spec = xindu_spec()

    assert spec.method == "POST"
    assert spec.url == "https://xindu.xyz/v1/chat/completions"
    assert spec.headers["Authorization"] == "Bearer $XINDU_API_KEY"
    assert spec.model_name == "gpt-5.4-mini"
    assert spec.modality == Modality.TEXT


@pytest.mark.asyncio
async def test_xindu_preset_probe_sends_prompt_and_resolved_bearer_header(monkeypatch):
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(
            method=request.method,
            url=str(request.url),
            authorization=request.headers.get("Authorization"),
            content=request.content,
        )
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )
    set_secrets({"XINDU_API_KEY": "sk-test-FAKE-xindu-token-0001"})
    try:
        response = await xindu_spec().probe('Say "hi"')
    finally:
        set_secrets({})

    assert response.status_code == 200
    assert captured["method"] == "POST"
    assert captured["url"] == "https://xindu.xyz/v1/chat/completions"
    assert captured["authorization"] == "Bearer sk-test-FAKE-xindu-token-0001"
    body = json.loads(captured["content"])
    assert body["model"] == "gpt-5.4-mini"
    assert body["max_tokens"] == 1024
    assert body["messages"] == [{"role": "user", "content": 'Say "hi"'}]
