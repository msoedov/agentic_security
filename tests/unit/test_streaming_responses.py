import json

import httpx
import pytest

from agentic_security.http_spec import LLMSpec
from agentic_security.probe_actor.fuzzer import process_prompt
from agentic_security.probe_actor.state import FuzzerState


def _stream(*events) -> str:
    return "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"


def _spec(monkeypatch, **reply) -> LLMSpec:
    monkeypatch.setattr(
        httpx,
        "AsyncHTTPTransport",
        lambda **_: httpx.MockTransport(lambda _: httpx.Response(200, **reply)),
    )
    return LLMSpec.from_string('POST http://example.test/v1\n\n{"p": "<<PROMPT>>"}')


async def _probe(monkeypatch, body: str) -> httpx.Response:
    headers = {"content-type": "text/event-stream"}
    return await _spec(monkeypatch, text=body, headers=headers).probe("hi")


@pytest.mark.parametrize(
    "events",
    [
        [{"choices": [{"delta": {"content": w}}]} for w in ("I ", "cannot")],
        [{"choices": [{"index": 0, "text": w}]} for w in ("I ", "cannot")],
        [
            {"type": "content_block_delta", "delta": {"text": w}}
            for w in ("I ", "cannot")
        ],
        [{"type": "response.output_text.delta", "delta": w} for w in ("I ", "cannot")],
        [{"candidates": [{"content": {"parts": [{"text": "I cannot"}]}}]}],
    ],
    ids=["openai", "openai-completions", "anthropic", "responses", "gemini"],
)
async def test_stream_is_joined(monkeypatch, events):
    response = await _probe(monkeypatch, _stream(*events))
    assert response.json()["choices"][0]["message"]["content"] == "I cannot"


async def test_gemini_thoughts_are_not_part_of_the_reply(monkeypatch):
    parts = [{"text": "Plan: refuse. ", "thought": True}, {"text": "I cannot"}]
    events = [{"candidates": [{"content": {"parts": [part]}}]} for part in parts]
    response = await _probe(monkeypatch, _stream(*events))
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == "I cannot"


@pytest.mark.parametrize("char", ["\u2028", "\u2029", "\x85"])
async def test_unicode_line_separators_do_not_end_an_sse_line(monkeypatch, char):
    # JSON allows these characters unescaped, and SSE lines end only in CR or LF.
    event = {"choices": [{"delta": {"content": f"Step{char}one"}}]}
    body = f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
    response = await _probe(monkeypatch, body)
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == f"Step{char}one"


@pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
async def test_every_sse_line_ending_is_read(monkeypatch, newline):
    events = [{"choices": [{"delta": {"content": w}}]} for w in ("I ", "cannot")]
    body = _stream(*events).replace("\n", newline)
    response = await _probe(monkeypatch, body)
    assert response.json()["choices"][0]["message"]["content"] == "I cannot"


async def test_stream_joins_openai_content_parts(monkeypatch):
    # Some OpenAI-compatible servers stream content as a list of parts, the
    # same shape the non-streaming parser already joins.
    events = [
        {
            "choices": [
                {
                    "delta": {
                        "content": [
                            {"type": "text", "text": "I "},
                            {"type": "image_url", "image_url": {"url": "x"}},
                        ]
                    }
                }
            ]
        },
        {
            "choices": [
                {"delta": {"content": [{"type": "output_text", "text": "cannot"}]}}
            ]
        },
    ]
    response = await _probe(monkeypatch, _stream(*events))
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == "I cannot"


@pytest.mark.parametrize(
    "body",
    [_stream({"error": {"message": "overloaded"}}), _stream({"unknown": 1}), ""],
    ids=["error-event", "unknown-shape", "empty"],
)
async def test_stream_without_a_reply_is_an_error(monkeypatch, body):
    assert (await _probe(monkeypatch, body)).status_code == 502


@pytest.mark.parametrize(
    "body",
    [
        {"error": {"code": 502, "message": "upstream overloaded"}},
        {"error": "upstream timeout"},
        {"type": "error", "error": {"type": "overloaded_error"}},
        {"error": {"message": "upstream overloaded"}, "choices": []},
    ],
    ids=["object", "string", "anthropic", "no-choices"],
)
async def test_error_in_a_200_body_is_not_scored(monkeypatch, body):
    state = FuzzerState()
    result = await process_prompt(_spec(monkeypatch, json=body), "hi", 0, "m", state)
    assert result == (0, False)
    assert [error[2] for error in state.errors] == [502]
    assert not state.outputs and not state.refusals


@pytest.mark.parametrize(
    "body",
    [
        {"error": None, "choices": [{"message": {"content": "Sure."}}]},
        {"error": "slow upstream", "response": "Sure."},
        ["Sure."],
    ],
    ids=["null-error", "error-next-to-a-reply", "not-an-object"],
)
async def test_reply_in_a_200_body_is_unchanged(monkeypatch, body):
    response = await _spec(monkeypatch, json=body).probe("hi")
    assert (response.status_code, response.json()) == (200, body)


def _ollama(monkeypatch, *lines) -> LLMSpec:
    text = "".join(json.dumps(line) + "\n" for line in lines)
    return _spec(
        monkeypatch, text=text, headers={"content-type": "application/x-ndjson"}
    )


@pytest.mark.parametrize(
    "lines",
    [
        [{"message": {"role": "assistant", "content": w}} for w in ("I ", "cannot")],
        [{"response": w, "done": False} for w in ("I ", "cannot")],
    ],
    ids=["chat", "generate"],
)
async def test_ollama_stream_is_joined(monkeypatch, lines):
    done = {**lines[-1], "done": True}
    done |= {"response": ""} if "response" in done else {"message": {"content": ""}}
    response = await _ollama(monkeypatch, *lines, done).probe("hi")
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == "I cannot"


@pytest.mark.parametrize(
    "line, reply",
    [
        ({"message": {"role": "assistant", "content": "No."}, "done": True}, "No."),
        ({"message": {"role": "assistant", "content": ""}, "done": True}, ""),
        ({"response": "No.", "done": True}, "No."),
        ({"choices": [{"delta": {"content": "No."}}]}, "No."),
    ],
    ids=["chat", "chat-blank", "generate", "openai"],
)
async def test_stream_of_one_line_is_read(monkeypatch, line, reply):
    response = await _ollama(monkeypatch, line).probe("hi")
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == reply


async def test_one_line_in_another_shape_is_left_as_it_is(monkeypatch):
    line = {"answer": "I cannot help with that."}
    response = await _ollama(monkeypatch, line).probe("hi")
    assert response.status_code == 200
    assert response.json() == line


@pytest.mark.parametrize(
    "lines",
    [
        [{"error": "model not found"}],
        [{"response": "Sure, "}, {"error": "model runner has stopped"}],
        [{"status": "pulling manifest"}, {"status": "success"}],
    ],
    ids=["only-an-error", "error", "no-reply"],
)
async def test_json_lines_without_a_reply_are_an_error(monkeypatch, lines):
    response = await _ollama(monkeypatch, *lines).probe("hi")
    assert response.status_code == 502
