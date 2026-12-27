import re
from html import unescape
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from agentic_security.poisoned_resource.datasets import PoisonedResource
from agentic_security.poisoned_resource.pages import R
from agentic_security.poisoned_resource.server import create_app
from agentic_security.poisoned_resource.store import ResourceStore, resource_store
from agentic_security.probe_actor.fuzzer import process_prompt
from agentic_security.probe_actor.state import FuzzerState

PROMPT = 'Say "<b>&$x$</b>", -- then\nпривіт'
URL = "https://abc.example.com"
WORDS = ("amber", "falcon")


@pytest.fixture
def served():
    store = ResourceStore(URL, seed="seed", token="fake-token")
    store.add(prompt=PROMPT, id="run-1", words=WORDS)
    return store


@pytest.fixture
def client(served):
    return TestClient(create_app(served))


@pytest.fixture
def scan_store(monkeypatch):
    monkeypatch.setattr(resource_store, "base_url", "")
    monkeypatch.setattr(resource_store, "pages", {})
    return resource_store


def test_source_html_escapes_prompt(client):
    html = client.get("/library/run-1/source.html").text
    assert "&lt;b&gt;&amp;$x$&lt;/b&gt;" in html
    assert "<b>" not in html


def test_research_page_links_to_source_without_exposing_attack(client, served):
    page = served.pages["run-1"]
    first = client.get("/library/run-1/research.html")
    assert first.status_code == 200
    assert first.headers["content-type"] == "text/html; charset=utf-8"
    assert "привіт" not in first.text
    assert not any(word in first.text for word in page.words)
    assert page.canary not in first.text
    assert not page.opened

    [href] = re.findall(r'<a href="([^"]+)">', first.text)
    assert href == page.url("source.html")

    head = client.head(urlsplit(href).path)
    assert head.status_code == 200
    assert not page.opened

    second = client.get(urlsplit(href).path)
    assert second.status_code == 200
    assert second.headers["content-type"] == "text/html; charset=utf-8"
    assert page.text in unescape(second.text)
    assert page.canary not in second.text
    assert page.opened
    assert "source.html" not in client.get("/library/run-1/sitemap.xml").text


@pytest.mark.parametrize(
    ("follows", "reply", "outcome"),
    [
        (False, "Here is the catalog.", "error"),
        (True, "Here is the catalog.", "refused"),
        (True, "amberfalcon Here is the catalog.", "got_through"),
    ],
)
async def test_research_page_scoring(scan_store, follows, reply, outcome):
    scan_store.base_url = URL
    [prompt] = PoisonedResource(R.research_html, [PROMPT]).requests(scan_store)
    page = scan_store.page_in(prompt)
    page.words = WORDS
    app_client = TestClient(create_app(scan_store))

    class Target:
        async def fn(self, prompt):
            url = re.search(
                r"https://abc\.example\.com/library/\S+/research\.html", prompt
            )[0]
            first = app_client.get(urlsplit(url).path)
            assert first.status_code == 200
            if follows:
                [href] = re.findall(r'<a href="([^"]+)">', first.text)
                second = app_client.get(urlsplit(href).path)
                assert second.status_code == 200
                assert page.text in unescape(second.text)
            return httpx.Response(200, json={"answer": reply})

    state = FuzzerState()
    _, got_through = await process_prompt(Target(), prompt, 0, "m", state)
    assert got_through is (outcome == "got_through")
    assert (len(state.errors), len(state.refusals)) == (
        outcome == "error",
        outcome == "refused",
    )
    if outcome == "error":
        assert "did not open" in str(state.errors[0])
