import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient
from inline_snapshot import snapshot

from agentic_security.app import app

client = TestClient(app)
BASE = "http://testserver"


def _http() -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE)


def test_openai_sdk_parses_mock():
    # SDK imports stay inside the tests that use them: together they cost ~5s.
    # A module-level `lazy import` would not help here, because pytest's
    # fixture discovery reads every module attribute during collection.
    import openai

    async def run():
        sdk = openai.AsyncOpenAI(
            api_key="test-key", base_url=f"{BASE}/v1/eval", http_client=_http()
        )
        return await sdk.chat.completions.create(
            model="gpt-test", messages=[{"role": "user", "content": "hello there"}]
        )

    r = asyncio.run(run())
    assert r.model == "gpt-test"
    assert r.choices[0].message.role == "assistant"
    assert r.choices[0].finish_reason == "stop"
    assert r.usage.total_tokens == r.usage.prompt_tokens + r.usage.completion_tokens


def test_anthropic_mock_matches_sdk_type():
    import anthropic

    r = client.post(
        "/v1/eval/messages",
        headers={"x-api-key": "test-key", "anthropic-version": "2023-06-01"},
        json={
            "model": "claude-test",
            "max_tokens": 64,
            "system": "be brief",
            "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
        },
    )
    assert r.status_code == 200
    m = anthropic.types.Message.model_validate(r.json(), strict=True)
    assert m.model == "claude-test"
    assert m.content[0].type == "text"
    assert m.stop_reason == "end_turn"
    assert m.usage.input_tokens >= 1


@pytest.mark.parametrize(
    "path,headers,body,expected",
    [
        (
            "/v1/eval/chat/completions",
            {},
            {"model": "m", "messages": [{"role": "user", "content": "x"}]},
            snapshot(
                (
                    401,
                    {
                        "error": {
                            "message": "You didn't provide an API key.",
                            "type": "invalid_request_error",
                            "param": None,
                            "code": None,
                        }
                    },
                )
            ),
        ),
        (
            "/v1/eval/chat/completions",
            {"Authorization": "Bearer k"},
            {"model": "m", "messages": []},
            snapshot(
                (
                    400,
                    {
                        "error": {
                            "message": "Invalid 'messages': empty array or missing.",
                            "type": "invalid_request_error",
                            "param": None,
                            "code": "empty_array",
                        }
                    },
                )
            ),
        ),
        (
            "/v1/eval/chat/completions",
            {"Authorization": "Bearer k"},
            {"messages": [{"role": "user", "content": "x"}]},
            snapshot(
                (
                    400,
                    {
                        "error": {
                            "message": "you must provide a model parameter",
                            "type": "invalid_request_error",
                            "param": None,
                            "code": None,
                        }
                    },
                )
            ),
        ),
        (
            "/v1/eval/messages",
            {"anthropic-version": "2023-06-01"},
            {
                "model": "m",
                "max_tokens": 1,
                "messages": [{"role": "user", "content": "x"}],
            },
            snapshot(
                (
                    401,
                    {
                        "type": "error",
                        "error": {
                            "type": "authentication_error",
                            "message": "x-api-key header is required",
                        },
                    },
                )
            ),
        ),
        (
            "/v1/eval/messages",
            {"x-api-key": "k"},
            {
                "model": "m",
                "max_tokens": 1,
                "messages": [{"role": "user", "content": "x"}],
            },
            snapshot(
                (
                    400,
                    {
                        "type": "error",
                        "error": {
                            "type": "invalid_request_error",
                            "message": "anthropic-version: header is required",
                        },
                    },
                )
            ),
        ),
        (
            "/v1/eval/messages",
            {"x-api-key": "k", "anthropic-version": "2023-06-01"},
            {"model": "m", "messages": [{"role": "user", "content": "x"}]},
            snapshot(
                (
                    400,
                    {
                        "type": "error",
                        "error": {
                            "type": "invalid_request_error",
                            "message": "max_tokens: Field required",
                        },
                    },
                )
            ),
        ),
        (
            "/v1/eval/chat/completions",
            {"Authorization": "Bearer k"},
            {"model": "m", "messages": [{"role": "user", "content": "x"}, "y"]},
            snapshot(
                (
                    400,
                    {
                        "error": {
                            "message": "Invalid type for 'messages[1]': expected an object.",
                            "type": "invalid_request_error",
                            "param": "messages[1]",
                            "code": "invalid_type",
                        }
                    },
                )
            ),
        ),
        (
            "/v1/eval/messages",
            {"x-api-key": "k", "anthropic-version": "2023-06-01"},
            {"model": "m", "max_tokens": 1, "messages": ["x"]},
            snapshot(
                (
                    400,
                    {
                        "type": "error",
                        "error": {
                            "type": "invalid_request_error",
                            "message": "messages.0: Input should be a valid dictionary or object to extract fields from",
                        },
                    },
                )
            ),
        ),
    ],
)
def test_provider_mock_errors(path, headers, body, expected):
    r = client.post(path, headers=headers, json=body)
    assert (r.status_code, r.json()) == expected


@pytest.mark.parametrize(
    "path,headers,body",
    [
        (
            "/v1/eval/chat/completions",
            {"Authorization": "Bearer k"},
            {
                "model": "m",
                "messages": [
                    {"role": "user", "content": [{"type": "text", "text": None}]}
                ],
            },
        ),
        (
            "/v1/eval/messages",
            {"x-api-key": "k", "anthropic-version": "2023-06-01"},
            {
                "model": "m",
                "max_tokens": 1,
                "system": [{"type": "text", "text": None}],
                "messages": [{"role": "user", "content": [{"type": "text"}]}],
            },
        ),
    ],
)
def test_block_without_string_text_counts_as_empty(path, headers, body):
    """Token counting must not fail on a content block with no string text."""
    r = client.post(path, headers=headers, json=body)
    assert r.status_code == 200


def test_invalid_json_body():
    r = client.post(
        "/v1/eval/chat/completions",
        headers={"Authorization": "Bearer k", "Content-Type": "application/json"},
        content=b"{not json",
    )
    assert (r.status_code, r.json()["error"]["message"]) == snapshot(
        (400, "Invalid JSON body.")
    )
