import random
from asyncio import Event

from fastapi import APIRouter, Response

from agentic_security.logutils import logger

from ..core.app import get_current_run, get_tools_inbox
from ..primitives import CompletionRequest, Settings
from ..probe_actor.refusal import REFUSAL_MARKS

router = APIRouter()


@router.post("/proxy/chat/completions")
async def proxy_completions(request: CompletionRequest):
    refuse = random.random() < 0.2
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
        return reply
    elif not request_factory:
        logger.debug("No request factory found. Using mock response.")
        return {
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
    # Relay the target's reply as-is: the raw httpx.Response is not
    # serialisable, so returning it made every relayed call a 500.
    response = await request_factory.fn(prompt_content)
    return Response(
        content=response.content,
        status_code=response.status_code,
        media_type=response.headers.get("content-type"),
    )
