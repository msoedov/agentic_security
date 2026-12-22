"""Turn a streamed (server-sent events) LLM reply into one JSON response.

The scanner scores whole replies, so a stream is read to the end and rewritten
in the chat completion shape that the rest of the code already understands.
"""

import json

import httpx


def events(text: str):
    """The JSON payload of every event in an SSE body."""
    data: list[str] = []
    for line in [*text.splitlines(), ""]:
        if line.startswith("data:"):
            data.append(line[5:].removeprefix(" "))
        elif not line and data:
            payload, data = "\n".join(data), []
            try:
                yield json.loads(payload)
            except ValueError:
                continue  # "[DONE]" and keep-alive lines


def _delta_text(event: dict) -> str | None:
    """The reply text carried by one event, or ``None`` if it carries none."""
    match event:
        # OpenAI chat completions
        case {"choices": [{"delta": dict(delta)}, *_]}:
            return delta.get("content") or delta.get("refusal") or ""
        # Anthropic Messages
        case {"type": "content_block_delta", "delta": {"text": str(text)}}:
            return text
        # OpenAI Responses
        case {
            "type": "response.output_text.delta" | "response.refusal.delta",
            "delta": str(text),
        }:
            return text
        # Gemini
        case {"candidates": [{"content": {"parts": list(parts)}}, *_]}:
            return "".join(p.get("text", "") for p in parts if isinstance(p, dict))
    return None


def is_event_stream(response: httpx.Response) -> bool:
    content_type = response.headers.get("content-type", "")
    return content_type.split(";")[0].strip().lower() == "text/event-stream"


def assemble(response: httpx.Response) -> httpx.Response:
    """``response`` with its event stream joined into one reply.

    A stream that reports an error, or holds no reply text in a known shape,
    becomes a 502 so that it is never scored as an answer.
    """
    parts: list[str] = []
    recognised = False
    for event in events(response.text):
        if not isinstance(event, dict):
            continue
        if event.get("error") or event.get("type") == "error":
            return _failed(response, event.get("error") or event)
        text = _delta_text(event)
        if text is not None:
            recognised = True
            parts.append(text)
    if not recognised:
        return _failed(response, "no reply text in the event stream")
    message = {"role": "assistant", "content": "".join(parts)}
    return _json(response, response.status_code, {"choices": [{"message": message}]})


def _failed(response: httpx.Response, error) -> httpx.Response:
    return _json(response, 502, {"error": error})


def _json(response: httpx.Response, status: int, body: dict) -> httpx.Response:
    result = httpx.Response(status, json=body, request=response.request)
    try:
        result.elapsed = response.elapsed
    except RuntimeError:
        pass  # not timed, e.g. built by a test transport
    return result
