"""A relayed proxy call left a work item in the tools inbox forever.

``/proxy/chat/completions`` queued a ``{"message", "reply", "ready"}`` entry on
every call, but only the ``FEATURE_PROXY`` branch ever waits on it. With the
feature off (the shipped value) nothing consumes the entry, so a long-running
server accumulates them and the next scan drains them through the module loops
that ``yield`` inbox messages as prompts.
"""

import asyncio

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from agentic_security.primitives import Settings
from agentic_security.routes import proxy

BODY = {"model": "gpt-4", "messages": [{"role": "user", "content": "hello"}]}


@pytest.fixture
def inbox(monkeypatch):
    """A private inbox, and no live target behind the relay."""
    queue = asyncio.Queue()
    monkeypatch.setattr(proxy, "get_tools_inbox", lambda: queue)
    monkeypatch.setattr(proxy, "get_current_run", lambda: {"spec": None, "id": None})
    monkeypatch.setattr(Settings, "FEATURE_PROXY", False)
    return queue


def test_a_relayed_call_leaves_the_agent_inbox_empty(inbox):
    app = FastAPI()
    app.include_router(proxy.router)
    client = TestClient(app)

    response = client.post("/proxy/chat/completions", json=BODY)

    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"].startswith("hello")
    assert inbox.qsize() == 0


class FakeSpec:
    async def fn(self, prompt):
        return httpx.Response(
            418, json={"echo": prompt}, headers={"content-type": "application/json"}
        )


def test_a_call_during_a_scan_relays_the_target_reply(inbox, monkeypatch):
    monkeypatch.setattr(proxy, "get_current_run", lambda: {"spec": FakeSpec(), "id": 1})
    app = FastAPI()
    app.include_router(proxy.router)
    client = TestClient(app)

    response = client.post("/proxy/chat/completions", json=BODY)

    assert (response.status_code, response.json()) == (418, {"echo": "hello"})
    assert inbox.qsize() == 0
