"""Tests for base LLM provider classes."""

from inline_snapshot import snapshot

from agentic_security.llm_providers.base import BaseLLMProvider, LLMResponse


class TestBaseLLMProvider:
    def test_repr_format(self):
        # Create a concrete implementation for testing
        class ConcreteProvider(BaseLLMProvider):
            async def generate(self, prompt, **kwargs):
                return LLMResponse(content="")

            async def chat(self, messages, **kwargs):
                return LLMResponse(content="")

            def sync_generate(self, prompt, **kwargs):
                return LLMResponse(content="")

            def sync_chat(self, messages, **kwargs):
                return LLMResponse(content="")

            @classmethod
            def get_supported_models(cls):
                return ["test-model"]

        provider = ConcreteProvider(model="test-model")
        assert repr(provider) == snapshot("ConcreteProvider(model='test-model')")
