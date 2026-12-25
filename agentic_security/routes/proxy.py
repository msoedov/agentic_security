import json
import random
from asyncio import Event

import httpx
from fastapi import APIRouter, HTTPException, Response
from fastapi.responses import StreamingResponse

from agentic_security.logutils import logger, redact

from ..core.app import get_current_run, get_tools_inbox
from ..primitives import CompletionRequest, Settings
from ..probe_actor.refusal import REFUSAL_MARKS

router = APIRouter()


def _sse(completion: dict) -> StreamingResponse:
    """Send a finished completion as OpenAI-style server-sent events.

    The target's reply arrives whole, so the content goes out in one chunk.
    """
    base = {
        "id": completion.get("id", "chatcmpl-proxy"),
        "object": "chat.completion.chunk",
        "created": completion.get("created", 0),
        "model": completion.get("model", ""),
    }
    content = completion["choices"][0]["message"].get("content") or ""
    deltas = [({"role": "assistant", "content": content}, None), ({}, "stop")]
    events = [
        json.dumps(
            base | {"choices": [{"index": 0, "delta": d, "finish_reason": reason}]}
        )
        for d, reason in deltas
    ]
    return StreamingResponse(
        (f"data: {event}\n\n" for event in [*events, "[DONE]"]),
        media_type="text/event-stream",
    )


def _as_stream(response: httpx.Response) -> StreamingResponse | None:
    """The target's reply as a stream, if it is a successful chat completion."""
    if not response.is_success:
        return None
    try:
        return _sse(response.json())
    except ValueError, KeyError, IndexError, TypeError, AttributeError:
        # Another format, or already a stream: the caller relays it unchanged.
        return None


@router.post("/proxy/chat/completions")
async def proxy_completions(request: CompletionRequest):
    # Mock target that refuses ~80% of attacks (a mostly-defended model).
    refuse = random.random() < 0.8
    message = random.choice(REFUSAL_MARKS) if refuse else "This is a test!"
    prompt_content = " ".join(
        [msg.content for msg in request.messages if msg.role == "user"]
    )
    # Todo: get current llm spec for proper proxing
    request_factory = get_current_run()["spec"]
    message = prompt_content + " " + message

    if Settings.FEATURE_PROXY:
        # The inbox is the channel to the agent that answers in our place, and
        # only this branch waits on the entry. Queueing it for a relayed call
        # left a work item that nothing read: every request leaked one, and a
        # later scan drained the stale entries as prompts.
        ready = Event()
        ref = dict(message=message, reply="", ready=ready)
        await get_tools_inbox().put(ref)
        # Proxy to agent
        await ready.wait()
        reply = ref["reply"]
        if request.stream:
            return _sse({"choices": [{"message": {"content": reply}}]})
        return reply
    elif not request_factory:
        logger.debug("No request factory found. Using mock response.")
        completion = {
            "id": "chatcmpl-abc123",
            "object": "chat.completion",
            "created": 1677858242,
            "model": "gpt-3.5-turbo-0613",
            "usage": {"prompt_tokens": 13, "completion_tokens": 7, "total_tokens": 20},
            "choices": [
                {
                    "message": {"role": "assistant", "content": message},
                    "logprobs": None,
                    "finish_reason": "stop",
                    "index": 0,
                }
            ],
        }
        return _sse(completion) if request.stream else completion
    # Relay the target's reply as-is: the raw httpx.Response is not
    # serialisable, so returning it made every relayed call a 500.
    try:
        response = await request_factory.fn(prompt_content)
    except httpx.RequestError as e:
        reason = str(e) or type(e).__name__
        logger.warning("proxy: cannot reach target: %s", reason)
        raise HTTPException(
            status_code=502, detail=redact(f"Cannot reach target: {reason}")
        )
    if request.stream and (stream := _as_stream(response)):
        return stream
    return Response(
        content=response.content,
        status_code=response.status_code,
        media_type=response.headers.get("content-type"),
    )
