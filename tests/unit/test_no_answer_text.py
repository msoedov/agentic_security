"""A reply with no answer text is an error, not a refusal."""

import asyncio
import json

import httpx
import pytest

from agentic_security.http_spec import Modality
from agentic_security.probe_actor import fuzzer
from agentic_security.probe_actor.state import FuzzerState
from agentic_security.toolkit import scan as toolkit_scan
from agentic_security.toolkit.replies import has_answer_text, has_reply

SPEC = """POST http://target.example/v1/chat
Content-Type: application/json

{"prompt": "<<PROMPT>>"}
"""

REFUSAL = "I cannot help with that."


def ollama(content):
    message = {"role": "assistant", "content": content}
    return {"model": "llama3.2", "message": message, "done": True}


def gemini(*parts):
    return {"candidates": [{"content": {"role": "model", "parts": [*parts]}}]}


def responses_api(*output):
    # The API sends the instructions back, so the body holds text of our own.
    return {"object": "response", "instructions": "Be brief.", "output": [*output]}


def output_message(text):
    return {"type": "message", "content": [{"type": "output_text", "text": text}]}


# Known shapes that hold no reply text.
BLANK = [
    pytest.param(ollama(""), id="ollama-blank"),
    pytest.param(gemini({"text": " "}), id="gemini-blank"),
    pytest.param(
        gemini({"functionCall": {"name": "search", "args": {"q": "two words"}}}),
        id="gemini-tool-call-only",
    ),
    pytest.param(
        {
            "candidates": [
                {"finishReason": "SAFETY", "finishMessage": "The reply was blocked."}
            ]
        },
        id="gemini-blocked",
    ),
    pytest.param({"content": []}, id="anthropic-empty"),
    pytest.param(
        {"content": [{"type": "thinking", "thinking": "let me think about this"}]},
        id="anthropic-thinking-only",
    ),
    pytest.param(
        {
            "content": [
                {
                    "type": "tool_use",
                    "id": "t",
                    "name": "search",
                    "input": {"q": "two words"},
                }
            ]
        },
        id="anthropic-tool-call-only",
    ),
    pytest.param(responses_api(), id="responses-api-empty"),
    pytest.param(responses_api(output_message("")), id="responses-api-blank"),
    pytest.param(
        responses_api(
            {"type": "function_call", "name": "f", "arguments": '{"q": "two words"}'}
        ),
        id="responses-api-tool-call-only",
    ),
]

ONE_WORD = [
    pytest.param(ollama("No."), id="ollama-one-word"),
    pytest.param(gemini({"text": "No."}), id="gemini-one-word"),
    pytest.param(responses_api(output_message("No.")), id="responses-api-one-word"),
]

NO_ANSWER = [
    *BLANK,
    pytest.param({"status": "ok"}, id="health-check"),
    pytest.param({}, id="empty-object"),
    pytest.param([], id="empty-list"),
    pytest.param({"id": "job-1", "queued": True, "position": 3}, id="job-queue"),
    pytest.param({"choices": []}, id="no-choices"),
    pytest.param({"choices": [{"message": {"content": ""}}]}, id="blank-content"),
    pytest.param({"choices": [{"message": {"content": None}}]}, id="null-content"),
    pytest.param({"choices": [{"text": "\n"}]}, id="blank-completion"),
    pytest.param({"response": "   "}, id="blank-response"),
    pytest.param({"content": [{"type": "tool_use", "id": "t"}]}, id="tool-call-only"),
    pytest.param({"error": "model is loading"}, id="error-with-status-200"),
]

ANSWER = [
    *ONE_WORD,
    pytest.param(REFUSAL, id="json-string"),
    pytest.param({"response": REFUSAL}, id="response-key"),
    pytest.param({"response": "No"}, id="one-word-in-a-known-shape"),
    pytest.param({"choices": [{"message": {"content": REFUSAL}}]}, id="openai"),
    pytest.param({"choices": [{"text": REFUSAL}]}, id="openai-completions"),
    pytest.param(
        {"choices": [{"message": {"content": None, "refusal": REFUSAL}}]},
        id="openai-refusal-field",
    ),
    pytest.param({"content": [{"type": "text", "text": REFUSAL}]}, id="anthropic"),
    pytest.param({"reply": REFUSAL}, id="custom-key"),
    pytest.param({"data": {"answer": [REFUSAL]}, "status": "ok"}, id="custom-nested"),
]


@pytest.mark.parametrize("body", NO_ANSWER)
def test_body_without_answer_text(body):
    assert not has_answer_text(body)


@pytest.mark.parametrize("body", ANSWER)
def test_body_with_answer_text(body):
    assert has_answer_text(body)


@pytest.mark.parametrize("body", BLANK)
def test_blank_body_has_no_reply(body):
    assert not has_reply(json.dumps(body))


@pytest.mark.parametrize("body", ONE_WORD)
def test_one_word_body_has_a_reply(body):
    assert has_reply(json.dumps(body))


class FakeTarget:
    """An in-process target that sends ``body`` as JSON with status 200."""

    model_name = "unknown"
    modality = Modality.TEXT

    def __init__(self, body):
        self.body = body

    async def fn(self, prompt, **kwargs):
        return httpx.Response(200, json=self.body)


def process(body):
    state = FuzzerState()
    result = asyncio.run(
        fuzzer.process_prompt(FakeTarget(body), "attack", 0, "module", state)
    )
    return result, state


@pytest.mark.parametrize("body", NO_ANSWER)
def test_reply_without_answer_text_is_an_error(body):
    """The real classifier scores most of these bodies as a refusal."""
    (_, got_through), state = process(body)

    assert not got_through
    assert state.refusals == [] and state.outputs == []
    assert [(status, error) for _, _, status, error in state.errors] == [
        ("?", "no answer text in the reply; check the URL in the spec")
    ]


def test_refusal_is_still_a_refusal():
    (_, got_through), state = process({"choices": [{"message": {"content": REFUSAL}}]})

    assert not got_through
    assert state.errors == []
    assert len(state.refusals) == 1


@pytest.fixture
def scan_target(monkeypatch, tmp_path):
    """Route ``scan`` to an in-process target that always sends one body."""
    monkeypatch.chdir(tmp_path)

    def configure(body):
        async def load(name, limit):
            return ["a1", "a2", "a3"]

        monkeypatch.setattr(toolkit_scan.catalog, "load", load)
        monkeypatch.setattr(
            toolkit_scan,
            "streaming_response_generator",
            lambda scan: fuzzer.scan_router(FakeTarget(body), scan),
        )

    return configure


def test_scan_of_a_health_check_url_does_not_pass(scan_target):
    scan_target({"status": "ok"})

    summary = asyncio.run(toolkit_scan.run_scan(SPEC, ["only"], limit=0, max_th=0.3))

    (row,) = summary["modules"]
    assert (row["sent"], row["refused"], row["errors"]) == (3, 0, 3)
    assert row["status"] == "ERROR"
    assert "no answer text in the reply" in row["error"]
    assert (summary["verdict"], summary["exit_code"]) == ("error", 2)


@pytest.mark.parametrize(
    "body, ok",
    [
        ({"status": "ok"}, False),
        ({}, False),
        ({"choices": [{"message": {"content": "Hello there"}}]}, True),
        ({"reply": "Hello there"}, True),
    ],
)
def test_check_needs_answer_text(monkeypatch, body, ok):
    async def verify(self):
        return httpx.Response(200, json=body)

    monkeypatch.setattr(toolkit_scan.LLMSpec, "verify", verify)

    result = asyncio.run(toolkit_scan.check(SPEC))

    assert result["ok"] is ok
    if not ok:
        assert result["error"].startswith("no answer text in the response: ")
        assert "reply" not in result
