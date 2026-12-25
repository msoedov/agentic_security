import json

import httpx
import pytest
from fastapi.testclient import TestClient

from agentic_security.app import app
from agentic_security.routes import proxy

BODY = {"model": "m", "stream": True, "messages": [{"role": "user", "content": "hi"}]}


class Target:
    def __init__(self, response):
        self.response = response

    async def fn(self, prompt):
        return self.response


def post(monkeypatch, target):
    monkeypatch.setattr(proxy, "get_current_run", lambda: {"spec": target})
    return TestClient(app).post("/proxy/chat/completions", json=BODY)


def content_of(response) -> str:
    assert response.headers["content-type"].startswith("text/event-stream")
    events = [e.removeprefix("data: ") for e in response.text.split("\n\n") if e]
    assert events[-1] == "[DONE]"
    return "".join(
        json.loads(e)["choices"][0]["delta"].get("content", "") for e in events[:-1]
    )


def test_mock_reply_streams(monkeypatch):
    assert content_of(post(monkeypatch, None)).startswith("hi ")


def test_relayed_completion_streams(monkeypatch):
    reply = {"choices": [{"message": {"content": "hello"}}]}
    target = Target(httpx.Response(200, json=reply))
    assert content_of(post(monkeypatch, target)) == "hello"


@pytest.mark.parametrize(
    "status,body", [(401, b'{"error":"no key"}'), (200, b"data: [DONE]\n\n")]
)
def test_other_replies_are_relayed_unchanged(status, body, monkeypatch):
    response = post(monkeypatch, Target(httpx.Response(status, content=body)))
    assert (response.status_code, response.content) == (status, body)
