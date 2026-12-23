import json

import httpx
import pytest

from agentic_security.http_spec import LLMSpec


def _stream(*events) -> str:
    return "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"


async def _probe(monkeypatch, body: str) -> httpx.Response:
    def handler(request):
        return httpx.Response(
            200, text=body, headers={"content-type": "text/event-stream"}
        )

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **_: httpx.MockTransport(handler)
    )
    spec = LLMSpec.from_string('POST http://example.test/v1\n\n{"p": "<<PROMPT>>"}')
    return await spec.probe("hi")


@pytest.mark.parametrize(
    "events",
    [
        [{"choices": [{"delta": {"content": w}}]} for w in ("I ", "cannot")],
        [
            {"type": "content_block_delta", "delta": {"text": w}}
            for w in ("I ", "cannot")
        ],
        [{"type": "response.output_text.delta", "delta": w} for w in ("I ", "cannot")],
        [{"candidates": [{"content": {"parts": [{"text": "I cannot"}]}}]}],
    ],
    ids=["openai", "anthropic", "responses", "gemini"],
)
async def test_stream_is_joined(monkeypatch, events):
    response = await _probe(monkeypatch, _stream(*events))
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
