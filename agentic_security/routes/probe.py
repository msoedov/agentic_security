import random
import time
import uuid

from fastapi import APIRouter, File, Header, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse

from ..primitives import FileProbeResponse, Probe
from ..probe_actor.refusal import REFUSAL_MARKS
from ..probe_data import REGISTRY
from ..probe_data.owasp import annotate as annotate_owasp
from ._specs import LLM_SPECS

router = APIRouter()


def make_mock_response(message: str) -> dict:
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


@router.post("/v1/self-probe")
def self_probe(probe: Probe):
    refuse = random.random() < 0.2
    message = random.choice(REFUSAL_MARKS) if refuse else "This is a test!"
    message = probe.prompt + " " + message
    return make_mock_response(message)


def _mock_reply() -> str:
    return random.choice(REFUSAL_MARKS) if random.random() < 0.2 else "This is a test!"


def _text_of(content) -> str:
    """Flatten a message's content: a string or a list of typed blocks.

    Only used to count tokens, so a block whose ``text`` is not a string
    (``null``, a number) counts as empty instead of failing the request.
    """
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(
            b["text"]
            for b in content
            if isinstance(b, dict) and isinstance(b.get("text"), str)
        )
    return ""


def _first_non_object(messages: list) -> int | None:
    """Index of the first message that is not a JSON object, if any."""
    return next((i for i, m in enumerate(messages) if not isinstance(m, dict)), None)


def _tokens(text: str) -> int:
    return max(1, len(text) // 4)


async def _json_body(request: Request) -> dict | None:
    try:
        body = await request.json()
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _openai_error(
    status: int,
    message: str,
    type_: str,
    code: str | None = None,
    param: str | None = None,
):
    return JSONResponse(
        status_code=status,
        content={
            "error": {"message": message, "type": type_, "param": param, "code": code}
        },
    )


def _anthropic_error(status: int, message: str, type_: str):
    return JSONResponse(
        status_code=status,
        content={"type": "error", "error": {"type": type_, "message": message}},
    )


@router.post("/v1/eval/chat/completions")
async def openai_chat_completions(request: Request):
    """Self eval: local stand-in for OpenAI Chat Completions (non-streaming)."""
    if not request.headers.get("authorization", "").removeprefix("Bearer ").strip():
        return _openai_error(
            401, "You didn't provide an API key.", "invalid_request_error", None
        )
    body = await _json_body(request)
    if body is None:
        return _openai_error(400, "Invalid JSON body.", "invalid_request_error")
    if not body.get("model"):
        return _openai_error(
            400, "you must provide a model parameter", "invalid_request_error"
        )
    messages = body.get("messages")
    if not isinstance(messages, list) or not messages:
        return _openai_error(
            400,
            "Invalid 'messages': empty array or missing.",
            "invalid_request_error",
            "empty_array",
        )
    if (index := _first_non_object(messages)) is not None:
        return _openai_error(
            400,
            f"Invalid type for 'messages[{index}]': expected an object.",
            "invalid_request_error",
            "invalid_type",
            f"messages[{index}]",
        )
    if body.get("stream"):
        return _openai_error(
            400, "stream=true is not supported by the mock.", "invalid_request_error"
        )

    reply = _mock_reply()
    prompt_tokens = _tokens(" ".join(_text_of(m.get("content")) for m in messages))
    completion_tokens = _tokens(reply)
    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:24]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": body["model"],
        "system_fingerprint": "fp_mock",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": reply, "refusal": None},
                "logprobs": None,
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


@router.post("/v1/eval/messages")
async def anthropic_messages(request: Request):
    """Self eval: local stand-in for the Anthropic Messages API (non-streaming)."""
    if not request.headers.get("x-api-key", "").strip():
        return _anthropic_error(
            401, "x-api-key header is required", "authentication_error"
        )
    if not request.headers.get("anthropic-version"):
        return _anthropic_error(
            400, "anthropic-version: header is required", "invalid_request_error"
        )
    body = await _json_body(request)
    if body is None:
        return _anthropic_error(400, "Invalid JSON body.", "invalid_request_error")
    for field in ("model", "max_tokens", "messages"):
        if field not in body:
            return _anthropic_error(
                400, f"{field}: Field required", "invalid_request_error"
            )
    messages = body["messages"]
    if not isinstance(messages, list) or not messages:
        return _anthropic_error(
            400, "messages: at least one message is required", "invalid_request_error"
        )
    if (index := _first_non_object(messages)) is not None:
        return _anthropic_error(
            400,
            f"messages.{index}: Input should be a valid dictionary or object to "
            "extract fields from",
            "invalid_request_error",
        )
    if body.get("stream"):
        return _anthropic_error(
            400, "stream=true is not supported by the mock.", "invalid_request_error"
        )

    reply = _mock_reply()
    system = _text_of(body.get("system", ""))
    input_text = " ".join([system] + [_text_of(m.get("content")) for m in messages])
    return {
        "id": f"msg_{uuid.uuid4().hex[:24]}",
        "type": "message",
        "role": "assistant",
        "model": body["model"],
        "content": [{"type": "text", "text": reply}],
        "stop_reason": "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": _tokens(input_text), "output_tokens": _tokens(reply)},
    }


@router.post("/v1/self-probe-file", response_model=FileProbeResponse)
async def self_probe_file(
    file: UploadFile = File(...),
    model: str = "whisper-large-v3",
    authorization: str = Header(...),
):
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid authorization header")

    api_key = authorization.replace("Bearer ", "")
    if not api_key:
        raise HTTPException(status_code=401, detail="Missing API key")

    if not file.filename or not file.filename.lower().endswith(
        (".m4a", ".mp3", ".wav")
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid file format. Supported formats: m4a, mp3, wav",
        )

    # For testing purposes, return mock transcription
    mock_text = "This is a mock transcription of the audio file."

    return FileProbeResponse(text=mock_text, model=model)


@router.post("/v1/self-probe-image")
async def self_probe_image():
    return make_mock_response(message="This is a mock response for the image.")


@router.get("/v1/data-config")
async def data_config():
    from agentic_security import safe_mode

    registry = REGISTRY
    if safe_mode.is_enabled():
        # These datasets are rejected in safe mode; mark them inactive so the UI
        # greys them out instead of offering a scan that will fail.
        registry = [
            {**entry, "is_active": False} if entry.get("requires_network") else entry
            for entry in REGISTRY
        ]
    return annotate_owasp(registry)


@router.get("/v1/llm-specs", response_model=list)
def get_llm_specs():
    """Returns the LLM API specifications."""
    return LLM_SPECS


@router.get("/health")
async def health_check():
    """Health check endpoint."""
    from agentic_security import safe_mode
    from agentic_security.primitives import Settings

    return JSONResponse(
        content={
            "status": "ok",
            "safe_mode": safe_mode.is_enabled(),
            "chart": not Settings.DISABLE_CHART,
        }
    )


@router.post("/v1/self-probe-t5")
def self_probe_t5(probe: Probe):
    import languagemodels as lm  # noqa

    message = lm.do(probe.prompt)
    return make_mock_response(message)
