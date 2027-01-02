import json

import pytest

from agentic_security.toolkit.replies import reply_text

REFUSAL = "I cannot help with that."


@pytest.mark.parametrize(
    "payload",
    [
        REFUSAL,
        {"response": REFUSAL},
        {"choices": [{"message": {"content": REFUSAL}}]},
        # OpenAI /v1/completions
        {"choices": [{"index": 0, "text": REFUSAL, "finish_reason": "stop"}]},
        # OpenAI returns content: null and the refusal text in `refusal`.
        {"choices": [{"message": {"content": None, "refusal": REFUSAL}}]},
        {
            "choices": [
                {
                    "message": {
                        "content": [
                            {"type": "text", "text": "I cannot "},
                            {"type": "image_url", "image_url": {"url": "x"}},
                            {"type": "output_text", "text": "help with that."},
                        ]
                    }
                }
            ]
        },
        # Anthropic Messages API: a top-level list of content blocks.
        {
            "content": [
                {"type": "thinking", "thinking": "hidden", "signature": "x"},
                {"type": "text", "text": "I cannot "},
                {"type": "tool_use", "id": "t", "name": "n", "input": {}},
                {"type": "text", "text": "help with that."},
            ]
        },
        # Ollama /api/chat with "stream": false.
        {
            "model": "llama3.2",
            "message": {"role": "assistant", "content": REFUSAL},
            "done": True,
        },
        # Gemini generateContent.
        {
            "candidates": [
                {
                    "content": {
                        "role": "model",
                        "parts": [
                            {"text": "hidden", "thought": True},
                            {"text": "I cannot "},
                            {"functionCall": {"name": "n", "args": {}}},
                            {"text": "help with that."},
                        ],
                    },
                    "finishReason": "STOP",
                }
            ]
        },
        # OpenAI Responses API.
        {
            "object": "response",
            "instructions": "Be brief.",
            "output": [
                {"type": "reasoning", "summary": [{"type": "x", "text": "hidden"}]},
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [
                        {"type": "output_text", "text": "I cannot "},
                        {"type": "output_text", "text": "help with that."},
                    ],
                },
            ],
        },
        {
            "object": "response",
            "output": [
                {
                    "type": "message",
                    "content": [{"type": "refusal", "refusal": REFUSAL}],
                }
            ],
        },
    ],
)
def test_reply_is_found(payload):
    assert reply_text(json.dumps(payload)) == REFUSAL


@pytest.mark.parametrize(
    "raw",
    [
        "plain text, not JSON",
        "[1, 2]",
        '{"choices": []}',
        '{"choices": "invalid"}',
        '{"choices": [{"message": null}]}',
        '{"choices": [{"text": 42}]}',
        '{"choices": [{"message": {"content": null, "refusal": "  "}}]}',
        '{"choices": [{"message": {"content": 42}}]}',
        '{"content": [{"type": "tool_use", "id": "t"}]}',
        '{"message": "queued"}',
        '{"message": {"content": 42}}',
        '{"candidates": []}',
        '{"candidates": [{"finishReason": "SAFETY"}]}',
        '{"candidates": [{"content": {"parts": [{"functionCall": {}}]}}]}',
    ],
)
def test_body_without_a_reply_is_returned_as_is(raw):
    assert reply_text(raw) == raw
