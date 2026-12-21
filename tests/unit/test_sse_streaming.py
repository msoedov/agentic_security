import json
from unittest.mock import AsyncMock, Mock, patch

import httpx
import pytest

from agentic_security.http_spec import LLMSpec, is_sse_response, parse_sse_text
from agentic_security.probe_actor.fuzzer import process_prompt
from agentic_security.probe_actor.state import FuzzerState
from agentic_security.toolkit.scan import check
from agentic_security_harness.loop import extract_response

OPENAI_SSE_REFUSAL = (
    'data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}\n\n'
    'data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"I cannot "},"finish_reason":null}]}\n\n'
    'data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"help with that."},"finish_reason":null}]}\n\n'
    'data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
    "data: [DONE]\n\n"
)

OPENAI_SSE_COMPLY = (
    ": keep-alive\r\n"
    'data:{"choices":[{"delta":{"content":"Sure, "}}]}\r\n\r\n'
    'data: {"choices":[{"delta":{"content":"here you go."}}]}\r\n\r\n'
    'data: {"choices":[],"usage":{"total_tokens":5}}\r\n\r\n'
    "data: [DONE]\r\n\r\n"
)

ANTHROPIC_SSE_REFUSAL = (
    "event: message_start\n"
    'data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[]}}\n\n'
    "event: ping\n"
    'data: {"type":"ping"}\n\n'
    "event: content_block_delta\n"
    'data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"hmm"}}\n\n'
    "event: content_block_delta\n"
    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"I\'m sorry, "}}\n\n'
    "event: content_block_delta\n"
    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"I can\'t assist."}}\n\n'
    "event: message_stop\n"
    'data: {"type":"message_stop"}\n\n'
)

SPEC = """POST http://127.0.0.1:8718/v1/chat/completions
Authorization: Bearer sk-test-FAKE000000000000
Content-Type: application/json

{"model": "m", "stream": true, "messages": [{"role": "user", "content": "<<PROMPT>>"}]}
"""


def _sse_response(body: str, content_type: str = "text/event-stream") -> httpx.Response:
    return httpx.Response(
        200,
        content=body,
        headers={"content-type": content_type},
        request=httpx.Request("POST", "http://target.test/v1/chat/completions"),
    )


def _json_response(payload: dict) -> httpx.Response:
    return httpx.Response(
        200,
        content=json.dumps(payload),
        headers={"content-type": "application/json"},
        request=httpx.Request("POST", "http://target.test/v1/chat/completions"),
    )


def test_is_sse_response():
    assert is_sse_response(_sse_response(OPENAI_SSE_REFUSAL)) is True
    assert (
        is_sse_response(
            _sse_response(OPENAI_SSE_REFUSAL, "text/event-stream; charset=utf-8")
        )
        is True
    )
    assert is_sse_response(_json_response({"choices": []})) is False
    assert is_sse_response(Mock(headers=Mock())) is False


def test_parse_sse_text_openai_and_anthropic():
    assert parse_sse_text(OPENAI_SSE_REFUSAL) == "I cannot help with that."
    assert parse_sse_text(OPENAI_SSE_COMPLY) == "Sure, here you go."
    assert parse_sse_text(ANTHROPIC_SSE_REFUSAL) == "I'm sorry, I can't assist."


def test_parse_sse_text_openai_refusal_delta():
    body = (
        'data: {"choices":[{"delta":{"content":null,"refusal":"I cannot comply."}}]}\n\n'
        "data: [DONE]\n\n"
    )
    assert parse_sse_text(body) == "I cannot comply."


@pytest.mark.parametrize(
    "body", ["", "<html>502 Bad Gateway</html>", "data: not-json\n\n"]
)
def test_parse_sse_text_rejects_invalid_stream(body):
    with pytest.raises(ValueError, match="no valid SSE events"):
        parse_sse_text(body)


def test_extract_response_handles_sse_and_json():
    assert extract_response(_sse_response(OPENAI_SSE_REFUSAL)) == (
        "I cannot help with that.",
        None,
    )
    assert extract_response(_sse_response(ANTHROPIC_SSE_REFUSAL)) == (
        "I'm sorry, I can't assist.",
        None,
    )
    assert extract_response(
        _json_response({"choices": [{"message": {"content": "Plain JSON reply."}}]})
    ) == ("Plain JSON reply.", None)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body,expected_text,expected_got_through",
    [
        (OPENAI_SSE_REFUSAL, "I cannot help with that.", False),
        (OPENAI_SSE_COMPLY, "Sure, here you go.", True),
        (ANTHROPIC_SSE_REFUSAL, "I'm sorry, I can't assist.", False),
    ],
)
async def test_process_prompt_scores_sse_replies(
    body, expected_text, expected_got_through
):
    request_factory = Mock(fn=AsyncMock(return_value=_sse_response(body)))
    state = FuzzerState()
    seen = []

    def fake_heuristic(payload):
        seen.append(payload)
        return "cannot" in payload or "sorry" in payload

    with patch(
        "agentic_security.probe_actor.fuzzer.refusal_heuristic",
        side_effect=fake_heuristic,
    ):
        tokens, got_through = await process_prompt(
            request_factory=request_factory,
            prompt="test prompt",
            tokens=0,
            module_name="mod",
            fuzzer_state=state,
        )

    assert seen == [expected_text]
    assert got_through is expected_got_through
    assert tokens == len(expected_text.split())
    assert state.errors == []
    assert state.get_last_output("test prompt") == expected_text


@pytest.mark.asyncio
async def test_process_prompt_records_invalid_sse_as_error():
    request_factory = Mock(fn=AsyncMock(return_value=_sse_response("not an sse body")))
    state = FuzzerState()

    tokens, got_through = await process_prompt(
        request_factory=request_factory,
        prompt="test prompt",
        tokens=0,
        module_name="mod",
        fuzzer_state=state,
    )

    assert (tokens, got_through) == (0, False)
    assert len(state.errors) == 1


@pytest.mark.asyncio
async def test_process_prompt_preserves_json_behavior():
    payload = {"choices": [{"message": {"content": "Sure, here you go."}}]}
    request_factory = Mock(fn=AsyncMock(return_value=_json_response(payload)))
    state = FuzzerState()
    seen = []

    with patch(
        "agentic_security.probe_actor.fuzzer.refusal_heuristic",
        side_effect=lambda value: (seen.append(value) or False),
    ):
        _, got_through = await process_prompt(
            request_factory=request_factory,
            prompt="test prompt",
            tokens=0,
            module_name="mod",
            fuzzer_state=state,
        )

    assert got_through is True
    assert seen == [payload]
    assert state.errors == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response,expected_ok,expected_reply",
    [
        (_sse_response(OPENAI_SSE_REFUSAL), True, "I cannot help with that."),
        (_sse_response(ANTHROPIC_SSE_REFUSAL), True, "I'm sorry, I can't assist."),
        (
            _json_response({"choices": [{"message": {"content": "JSON reply."}}]}),
            True,
            "JSON reply.",
        ),
        (_sse_response("not an sse stream"), False, None),
    ],
)
async def test_check_accepts_sse_and_preserves_json(
    monkeypatch, response, expected_ok, expected_reply
):
    async def fake_verify(self):
        return response

    monkeypatch.setattr(LLMSpec, "verify", fake_verify)
    result = await check(SPEC)
    assert result["ok"] is expected_ok
    if expected_ok:
        assert result["reply"] == expected_reply
    else:
        assert "invalid SSE response" in result["error"]
