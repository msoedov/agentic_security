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
