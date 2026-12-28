"""Turn an LLM reply into a response that the scanner can score.

The scanner scores whole replies, so a stream (server-sent events, or JSON
lines as Ollama sends) is read to the end and rewritten in the chat completion
shape that the rest of the code already understands. An error sent with a
success status becomes a 502, so that it is never scored as an answer.
"""

import json
import re
from collections.abc import Iterable

import httpx

# The only line endings in SSE. str.splitlines() also breaks on characters such
# as U+2028, which JSON allows unescaped, and would cut a payload in two.
_LINE_END = re.compile(r"\r\n|\n|\r")

#: Top-level fields that hold the reply in the response shapes we know.
REPLY_FIELDS = ("choices", "content", "candidates", "output", "response", "text")


def normalize(response: httpx.Response) -> httpx.Response:
    """``response`` ready to score: a stream joined, a reported error as a 502."""
    if response.status_code >= 400:
        return response
    if is_event_stream(response):
        return assemble(response, events(response.text))
    try:
        body = response.json()
    except ValueError:
        if is_json_lines(response):
            return assemble(response, json_lines(response.text))
        return response
    if is_json_lines(response) and _delta_text(body) is not None:
        return assemble(response, [body])  # a stream of one line is valid JSON
    if (
        isinstance(body, dict)
        and body.get("error")
        and not any(body.get(field) for field in REPLY_FIELDS)
    ):
        return _json(response, 502, body)
    return response


def events(text: str):
    """The JSON payload of every event in an SSE body."""
    data: list[str] = []
    for line in [*_LINE_END.split(text), ""]:
        if line.startswith("data:"):
            data.append(line[5:].removeprefix(" "))
        elif not line and data:
            payload, data = "\n".join(data), []
            try:
                yield json.loads(payload)
            except ValueError:
                continue  # "[DONE]" and keep-alive lines


def json_lines(text: str):
    """The JSON value on every line of a JSON Lines body."""
    for line in _LINE_END.split(text):
        try:
            yield json.loads(line)
        except ValueError:
            continue  # blank line


def _reply_text(value) -> str | None:
    """A string reply, or the joined text of content parts.

    OpenAI-compatible APIs may send ``content`` as a string or as a list of
    typed parts. Non-text parts are skipped. Anything else is ignored so a
    stream is never joined from a non-string value.
    """
    if isinstance(value, str):
        return value
    if not isinstance(value, list):
        return None
    chunks = []
    for part in value:
        if isinstance(part, str):
            chunks.append(part)
        elif (
            isinstance(part, dict)
            and part.get("type") in ("text", "output_text")
            and isinstance(part.get("text"), str)
        ):
            chunks.append(part["text"])
    return "".join(chunks)


def _delta_text(event: dict) -> str | None:
    """The reply text carried by one event, or ``None`` if it carries none."""
    match event:
        # OpenAI chat completions
        case {"choices": [{"delta": dict(delta)}, *_]}:
            text = _reply_text(delta.get("content"))
            if text:
                return text
            refusal = _reply_text(delta.get("refusal"))
            if refusal:
                return refusal
            return ""
        # OpenAI completions
        case {"choices": [{"text": str(text)}, *_]}:
            return text
        # Anthropic Messages
        case {"type": "content_block_delta", "delta": {"text": str(text)}}:
            return text
        # OpenAI Responses
        case {
            "type": "response.output_text.delta" | "response.refusal.delta",
            "delta": str(text),
        }:
            return text
        # Gemini. A part marked as a thought is reasoning, not the reply.
        case {"candidates": [{"content": {"parts": list(parts)}}, *_]}:
            return "".join(
                p["text"]
                for p in parts
                if isinstance(p, dict)
                and not p.get("thought")
                and isinstance(p.get("text"), str)
            )
        # Ollama /api/chat, then /api/generate
        case {"message": {"content": str(text)}} | {"response": str(text)}:
            return text
    return None


def _media_type(response: httpx.Response) -> str:
    content_type = response.headers.get("content-type", "")
    return content_type.split(";")[0].strip().lower()


def is_event_stream(response: httpx.Response) -> bool:
    return _media_type(response) == "text/event-stream"


def is_json_lines(response: httpx.Response) -> bool:
    return _media_type(response) in ("application/x-ndjson", "application/ndjson")


def assemble(response: httpx.Response, stream: Iterable) -> httpx.Response:
    """``response`` with the events of its stream joined into one reply.

    A stream that reports an error, or holds no reply text in a known shape,
    becomes a 502 so that it is never scored as an answer.
    """
    parts: list[str] = []
    recognised = False
    for event in stream:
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
