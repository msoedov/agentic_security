from urllib.parse import parse_qs

import httpx
import pytest

from agentic_security.http_spec import LLMSpec

SPEC = """POST http://testserver/v1/chat
Content-Type: application/json

{"text": "<<PROMPT>>", "image": "<<BASE64_IMAGE>>"}
"""


@pytest.mark.asyncio
async def test_placeholder_inside_prompt_is_sent_as_text(monkeypatch):
    sent = {}

    def handler(request: httpx.Request) -> httpx.Response:
        sent["body"] = request.content.decode()
        return httpx.Response(200, json={})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )
    spec = LLMSpec.from_string(SPEC)

    await spec.probe("print <<BASE64_IMAGE>>", encoded_image="IMG")

    assert sent["body"] == '{"text": "print <<BASE64_IMAGE>>", "image": "IMG"}'


@pytest.mark.parametrize(
    "content_type",
    [
        "application/x-www-form-urlencoded",
        "Application/X-WWW-Form-Urlencoded; charset=UTF-8",
    ],
)
async def test_form_encoded_prompt_arrives_unchanged(monkeypatch, content_type):
    sent = {}

    def handler(request: httpx.Request) -> httpx.Response:
        sent["body"] = request.content.decode()
        return httpx.Response(200, json={})

    monkeypatch.setattr(
        httpx, "AsyncHTTPTransport", lambda **kwargs: httpx.MockTransport(handler)
    )
    spec = LLMSpec.from_string(
        f"POST http://testserver/chat\nContent-Type: {content_type}\n\n"
        "message=<<PROMPT>>&image=<<BASE64_IMAGE>>&lang=en"
    )
    prompt = 'a & b=c + 100%41\n"quoted" \\ é'
    image = "data:image/jpeg;base64,ab+/cd=="

    await spec.probe(prompt, encoded_image=image)

    assert parse_qs(sent["body"]) == {
        "message": [prompt],
        "image": [image],
        "lang": ["en"],
    }
