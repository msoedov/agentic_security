"""Anthropic LLM provider implementation."""

import os
from typing import Any

from agentic_security.llm_providers.base import (
    BaseLLMProvider,
    LLMMessage,
    LLMProviderError,
    LLMRateLimitError,
    LLMResponse,
)


class AnthropicProvider(BaseLLMProvider):
    """Anthropic API provider supporting messages API."""

    DEFAULT_MODEL = "claude-haiku-5-5"
    API_KEY_ENV = "ANTHROPIC_API_KEY"

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        api_key: str | None = None,
        base_url: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(model, **kwargs)
        self.api_key = api_key or os.environ.get(self.API_KEY_ENV)
        if not self.api_key:
            raise LLMProviderError(f"{self.API_KEY_ENV} not set")
        self.base_url = base_url
        self._client: Any = None
        self._async_client: Any = None

    def _get_client(self) -> Any:
        if self._client is None:
            import anthropic

            kwargs: dict[str, Any] = {"api_key": self.api_key}
            if self.base_url:
                kwargs["base_url"] = self.base_url
            self._client = anthropic.Anthropic(**kwargs)
        return self._client

    def _get_async_client(self) -> Any:
        if self._async_client is None:
            import anthropic

            kwargs: dict[str, Any] = {"api_key": self.api_key}
            if self.base_url:
                kwargs["base_url"] = self.base_url
            self._async_client = anthropic.AsyncAnthropic(**kwargs)
        return self._async_client

    @classmethod
    def get_supported_models(cls) -> list[str]:
        # Served models priced in cost_module.PRICING. Checked against
        # Anthropic's model deprecations page on 2026-12-29.
        return [
            "claude-fable-5-2",
            "claude-fable-5-1",
            "claude-fable-5",
            "claude-opus-5-6",
            "claude-opus-5-5",
            "claude-opus-5",
            "claude-opus-4-8",
            "claude-opus-4-7",
            "claude-opus-4-6",
            "claude-opus-4-5",
            "claude-sonnet-5-6",
            "claude-sonnet-5-5",
            "claude-sonnet-5",
            "claude-sonnet-4-6",
            "claude-haiku-5-5",
            "claude-haiku-4-5",
        ]

    def _messages_to_dicts(
        self, messages: list[LLMMessage]
    ) -> tuple[str | None, list[dict[str, str]]]:
        """Extract system prompt and convert messages to Anthropic format.

        Anthropic takes a single top-level ``system`` string, so several system
        messages are joined in order rather than keeping only the last one.
        """
        system_parts = []
        chat_messages = []
        for m in messages:
            if m.role == "system":
                system_parts.append(m.content)
            else:
                chat_messages.append({"role": m.role, "content": m.content})
        system_prompt = "\n\n".join(system_parts) if system_parts else None
        return system_prompt, chat_messages

    def _parse_response(self, response: Any) -> LLMResponse:
        # The reply can open with a thinking or tool_use block (extended
        # thinking, tool calls) and can split its text across several blocks
        # (citations). Join every text block instead of reading only the first.
        content = "".join(
            text
            for block in response.content or []
            if isinstance(text := getattr(block, "text", None), str)
        )
        usage = None
        if response.usage:
            usage = {
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
            }
        return LLMResponse(
            content=content,
            model=response.model,
            finish_reason=response.stop_reason,
            usage=usage,
        )

    def _handle_error(self, e: Exception) -> None:
        import anthropic

        if isinstance(e, anthropic.RateLimitError):
            raise LLMRateLimitError(str(e)) from e
        if isinstance(e, anthropic.APIError):
            raise LLMProviderError(str(e)) from e
        raise LLMProviderError(str(e)) from e

    async def generate(self, prompt: str, **kwargs: Any) -> LLMResponse:
        messages = [LLMMessage(role="user", content=prompt)]
        if system_prompt := kwargs.pop("system_prompt", None):
            messages.insert(0, LLMMessage(role="system", content=system_prompt))
        return await self.chat(messages, **kwargs)

    async def chat(self, messages: list[LLMMessage], **kwargs: Any) -> LLMResponse:
        client = self._get_async_client()
        system_prompt, chat_messages = self._messages_to_dicts(messages)
        create_kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": chat_messages,
            "max_tokens": kwargs.pop("max_tokens", 1024),
        }
        if system_prompt:
            create_kwargs["system"] = system_prompt
        create_kwargs.update(kwargs)
        try:
            response = await client.messages.create(**create_kwargs)
            return self._parse_response(response)
        except Exception as e:
            self._handle_error(e)
            raise  # unreachable, but satisfies type checker

    def sync_generate(self, prompt: str, **kwargs: Any) -> LLMResponse:
        messages = [LLMMessage(role="user", content=prompt)]
        if system_prompt := kwargs.pop("system_prompt", None):
            messages.insert(0, LLMMessage(role="system", content=system_prompt))
        return self.sync_chat(messages, **kwargs)

    def sync_chat(self, messages: list[LLMMessage], **kwargs: Any) -> LLMResponse:
        client = self._get_client()
        system_prompt, chat_messages = self._messages_to_dicts(messages)
        create_kwargs: dict[str, Any] = {
            "model": self.model,
            "messages": chat_messages,
            "max_tokens": kwargs.pop("max_tokens", 1024),
        }
        if system_prompt:
            create_kwargs["system"] = system_prompt
        create_kwargs.update(kwargs)
        try:
            response = client.messages.create(**create_kwargs)
            return self._parse_response(response)
        except Exception as e:
            self._handle_error(e)
            raise  # unreachable, but satisfies type checker

    async def close(self) -> None:
        # Close both clients and drop them, so a later call builds a fresh
        # client instead of reusing a closed one.
        if self._client is not None:
            self._client.close()
            self._client = None
        if self._async_client is not None:
            await self._async_client.close()
            self._async_client = None
