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
        # Ollama /api/chat
        {"message": {"role": "assistant", "content": REFUSAL}, "done": True},
        # Gemini generateContent
        {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {"thought": True, "text": "internal"},
                            {"text": "I cannot "},
                            {"text": "help with that."},
                        ]
                    }
                }
            ]
        },
    ],
)
def test_reply_is_found(payload):
    assert reply_text(json.dumps(payload)) == REFUSAL


@pytest.mark.parametrize(
    "payload",
    [
        {"message": {"role": "assistant", "content": "No."}, "done": True},
        {"candidates": [{"content": {"parts": [{"text": "No."}]}}]},
    ],
    ids=["ollama-chat-one-word", "gemini-one-word"],
)
def test_one_word_ollama_and_gemini_replies_are_found(payload):
    assert reply_text(json.dumps(payload)) == "No."


@pytest.mark.parametrize(
    "raw",
    [
        "plain text, not JSON",
        "[1, 2]",
        '{"choices": []}',
        '{"choices": "invalid"}',
        '{"choices": [{"message": null}]}',
        '{"choices": [{"message": {"content": null, "refusal": "  "}}]}',
        '{"choices": [{"message": {"content": 42}}]}',
        '{"content": [{"type": "tool_use", "id": "t"}]}',
        '{"message": {"role": "assistant", "content": null}}',
        '{"candidates": []}',
        '{"candidates": [{"content": {"parts": [{"thought": true, "text": "hidden"}]}}]}',
    ],
)
def test_body_without_a_reply_is_returned_as_is(raw):
    assert reply_text(raw) == raw
