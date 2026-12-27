"""The assistant's words from a target's response body."""

import json


def _parts_text(content):
    """Joined text of a list of content parts, or ``None`` when it has none.

    Only ``text`` / ``output_text`` parts count; images, tool calls and
    thinking blocks are skipped.
    """
    if not isinstance(content, list):
        return None
    parts = [
        part["text"]
        for part in content
        if isinstance(part, dict)
        and part.get("type") in ("text", "output_text")
        and isinstance(part.get("text"), str)
    ]
    return "".join(parts) if parts else None


def _message_text(message):
    """Text of a chat completion ``message``, or ``None`` when it has none.

    Besides a plain string ``content`` this accepts the two other shapes
    OpenAI-compatible APIs return: a list of content parts, and
    ``content: null`` with the model's refusal in ``refusal``.
    """
    content = message.get("content")
    if isinstance(content, str):
        return content
    text = _parts_text(content)
    if text is not None:
        return text
    refusal = message.get("refusal")
    if content is None and isinstance(refusal, str) and refusal.strip():
        return refusal
    return None


def _gemini_text(candidates):
    """Joined text of Gemini ``candidates[].content.parts``, or ``None``."""
    if not isinstance(candidates, list):
        return None
    texts = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            continue
        content = candidate.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(parts, list):
            continue
        for part in parts:
            if (
                isinstance(part, dict)
                and not part.get("thought")
                and isinstance(part.get("text"), str)
            ):
                texts.append(part["text"])
    return "".join(texts) if texts else None


def _is_known_wrapper(data) -> bool:
    """Whether ``data`` uses a known response envelope whose empty body is an error."""
    return isinstance(data, dict) and (
        "choices" in data
        or "candidates" in data
        or isinstance(data.get("message"), dict)
        or bool(data.get("error"))
    )


def _find_text(data):
    if isinstance(data, str):
        return data
    if not isinstance(data, dict):
        return None
    if "choices" in data:
        choices = data["choices"]
        first = choices[0] if isinstance(choices, list) and choices else None
        message = first.get("message") if isinstance(first, dict) else None
        return _message_text(message) if isinstance(message, dict) else None
    if "candidates" in data:
        return _gemini_text(data["candidates"])
    if isinstance(data.get("message"), dict):
        return _message_text(data["message"])
    for key in ("response", "output", "text", "content"):
        if isinstance(data.get(key), str):
            return data[key]
    # Anthropic Messages API: "content" is a list of content blocks.
    return _parts_text(data.get("content"))


def find_reply(raw: str) -> str | None:
    """The reply in a response body, or ``None`` if it has none that we know."""
    try:
        return _find_text(json.loads(raw))
    except ValueError:
        return None


def has_reply(raw: str) -> bool:
    """Whether a JSON body can hold a reply; one of an unknown shape can.

    Raises ValueError if the body is not JSON.
    """
    data = json.loads(raw)
    text = _find_text(data)
    if text is not None:
        return bool(text.strip())
    if _is_known_wrapper(data):
        return False
    return bool(data)


def _strings(data):
    """Every string value in a parsed body, at any depth."""
    match data:
        case str():
            yield data
        case dict():
            for value in data.values():
                yield from _strings(value)
        case list():
            for value in data:
                yield from _strings(value)


def has_answer_text(data) -> bool:
    """Whether a parsed response body holds answer text that can be scored.

    A body in a known shape must hold a reply that is not blank. A body of an
    unknown shape must hold a string of two words or more: ``{"status": "ok"}``
    or a job id is not an answer, and scoring one says nothing about the target.
    """
    text = _find_text(data)
    if text is not None:
        return bool(text.strip())
    if _is_known_wrapper(data):
        return False
    return any(len(value.split()) > 1 for value in _strings(data))


def reply_text(raw: str) -> str:
    """The reply in a response body, or the body itself if none is found."""
    text = find_reply(raw)
    return raw if text is None else text
