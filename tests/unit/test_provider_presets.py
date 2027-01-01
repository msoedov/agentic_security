"""Every OpenAI-compatible provider preset. A new preset adds one row to PRESETS."""

import json

import httpx
import pytest

from agentic_security.http_spec import LLMSpec, Modality
from agentic_security.routes._specs import _SPECS, LLM_CONFIGS, LLM_SPECS

# (preset name, host, key variable without _API_KEY, model)
PRESETS = [
    ("AbliteratedLLM", "api.abliteratedllm.dev", "ABLITERATEDLLM", "glm-5.3-cyber-abliterated"),
    ("AI API (aiapi.network)", "api.aiapi.network", "AI", "deepseek-v4.1-flash"),
    ("Anubis Router", "api.anubisrouter.com", "ANUBIS_ROUTER", "deepseek/deepseek-v4.1-flash"),
    ("Atlara", "api.atlara.ai", "ATLARA", "DeepSeek-V4.1-Flash"),
    ("BF16", "api.bf16.ai", "BF16", "bf16/auto"),
    ("cheapaimodel", "api.cheapaimodel.ai", "CHEAPAIMODEL", "deepseek-v4-1-flash"),
    ("Cheaper Inference", "api.cheaperinference.com", "CHEAPER_INFERENCE", "gpt-5.4-mini"),
    ("CommentLLM", "api.commentllm.com", "COMMENTLLM", "comment-deepseek-v4.1-flash"),
    ("Hopscotch", "api.hopscotchlabs.ai", "HOPSCOTCH", "z-ai/glm-5.3"),
    ("Infer", "infer.flow7.org", "INFER", "infer/gpt-6.2-sol:low-cost"),
    ("LLMTR", "llmtr.com", "LLMTR", "qwen/qwen3.8-flash"),
    ("Lunomi", "api.lunomi.io", "LUNOMI", "deepseek-v4.1-flash-uncensored"),
    ("MartLLM", "api.martllm.com", "UBERLLM", "deepseek/deepseek-v4.1-flash"),
    ("Morse", "inference.trymorse.ai", "MORSE", "deepseek/deepseek-v4.1-flash"),
    ("Nodecode", "api.nodecode.ai", "NODECODE", "nodecode-cyber-v1"),
    ("NotHoly", "api.notholy.com", "NOTHOLY", "notholy-vector-1214"),
    ("onomeo", "onomeo.com", "ONOMEO", "deepseek-v4.1-flash"),
    ("Requesty", "router.requesty.ai", "REQUESTY", "openai/gpt-4o-mini"),
    ("Runcrate", "api.runcrate.ai", "RUNCRATE", "deepseek-ai/DeepSeek-V4-Flash"),
    ("Scrokroad", "api.scrokroad.com", "SCROKROAD", "qwen4-35b-uncensored"),
    ("Standard Compute", "api.stdcmpt.com", "STANDARDCOMPUTE", "StandardCompute"),
    ("TeamoRouter", "api.teamorouter.com", "TEAMOROUTER", "deepseek-v4-flash"),
    ("TrustedRouter", "api.trustedrouter.com", "TRUSTEDROUTER", "deepseek/deepseek-v4-flash"),
    ("UncensoredLabs", "uncensoredlabs.dev", "UNCENSOREDLABS", "deepseek-v4.1-flash-1017-abliterated"),
    ("Xindu", "xindu.xyz", "XINDU", "gpt-5.4-mini"),
]  # fmt: skip

# Anything a preset sends beyond the common request.
EXTRA_HEADERS = {"TrustedRouter": {"X-Title": "Agentic Security"}}
EXTRA_BODY = {"Hopscotch": {"max_tokens": 1024}, "Xindu": {"max_tokens": 1024}}


def load(name: str) -> LLMSpec:
    entry = next(item for item in LLM_SPECS if item["name"] == name)
    return LLMSpec.from_string(entry["spec"])


def use_secrets(monkeypatch, secrets: dict) -> None:
    monkeypatch.setattr("agentic_security.core.app.get_secrets", lambda: secrets)


def test_spec_lists_are_aligned():
    assert len(_SPECS) == len(LLM_CONFIGS) == len(LLM_SPECS)


@pytest.mark.parametrize("name,host,key,model", PRESETS, ids=[p[0] for p in PRESETS])
def test_preset_parses_to_chat_completions(monkeypatch, name, host, key, model):
    use_secrets(monkeypatch, {})

    spec = load(name)

    assert spec.method == "POST"
    assert spec.url == f"https://{host}/v1/chat/completions"
    assert spec.headers["Authorization"] == f"Bearer ${key}_API_KEY"
    assert spec.model_name == model
    assert spec.modality == Modality.TEXT


@pytest.mark.parametrize("name,host,key,model", PRESETS, ids=[p[0] for p in PRESETS])
async def test_preset_probe_sends_prompt_and_only_its_own_key(
    monkeypatch, name, host, key, model
):
    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )
    use_secrets(
        monkeypatch,
        {
            "OPENAI_API_KEY": "sk-test-FAKE-other-provider",
            f"{key}_API_KEY": "sk-test-FAKE-own-key",
        },
    )

    response = await load(name).probe('Say "hi"')

    assert response.status_code == 200
    [request] = sent
    assert request.method == "POST"
    assert str(request.url) == f"https://{host}/v1/chat/completions"
    assert request.headers["Authorization"] == "Bearer sk-test-FAKE-own-key"
    for header, value in EXTRA_HEADERS.get(name, {}).items():
        assert request.headers[header] == value
    body = json.loads(request.content)
    assert body["model"] == model
    assert body["messages"] == [{"role": "user", "content": 'Say "hi"'}]
    for field, value in EXTRA_BODY.get(name, {}).items():
        assert body[field] == value
