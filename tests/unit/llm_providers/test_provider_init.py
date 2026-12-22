import pytest
from inline_snapshot import snapshot

from agentic_security.llm_providers.anthropic_provider import AnthropicProvider
from agentic_security.llm_providers.base import LLMProviderError
from agentic_security.llm_providers.openai_provider import OpenAIProvider

PROVIDERS = [
    (OpenAIProvider, "OPENAI_API_KEY"),
    (AnthropicProvider, "ANTHROPIC_API_KEY"),
]


@pytest.mark.parametrize("cls,env", PROVIDERS)
def test_requires_api_key(cls, env, monkeypatch):
    monkeypatch.delenv(env, raising=False)
    with pytest.raises(LLMProviderError, match=env):
        cls()


@pytest.mark.parametrize("cls,env", PROVIDERS)
def test_env_defaults_and_overrides(cls, env, monkeypatch):
    monkeypatch.setenv(env, "env-key")
    default = cls()
    custom = cls(api_key="direct-key", model="m", base_url="https://custom.api.com")
    assert (default.api_key, default.model) == (
        "env-key",
        {OpenAIProvider: "gpt-4o-mini", AnthropicProvider: "claude-haiku-5-5"}[cls],
    )
    assert (custom.api_key, custom.model, custom.base_url) == snapshot(
        ("direct-key", "m", "https://custom.api.com")
    )
