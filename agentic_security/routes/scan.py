from asyncio import Event
from collections.abc import Generator
from datetime import datetime
from typing import Any

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    HTTPException,
    Query,
    UploadFile,
)
import httpx
from fastapi.responses import StreamingResponse

from agentic_security.logutils import logger, redact

from ..core.app import (
    get_tools_inbox,
    scan_running,
    set_current_run,
    stop_running_scans,
)
from ..dependencies import InMemorySecrets, get_in_memory_secrets
from ..http_spec import InvalidHTTPSpecError, LLMSpec
from ..mcp_spec import MCPSpec
from ..middleware.cors import require_trusted_origin
from ..primitives import LLMInfo, Scan
from ..probe_actor import fuzzer
from ..probe_data.data import parse_csv_content

router = APIRouter(dependencies=[Depends(require_trusted_origin)])


@router.post("/verify")
async def verify(
    info: LLMInfo, secrets: InMemorySecrets = Depends(get_in_memory_secrets)
) -> dict[str, int | str | float]:
    logger.info("verify: checking LLM spec connectivity")
    try:
        spec = LLMSpec.from_string(info.spec)
        r = await spec.verify()
    except InvalidHTTPSpecError as e:
        logger.warning("verify: invalid HTTP spec: %s", e)
        raise HTTPException(status_code=400, detail=redact(str(e)))
    except httpx.RequestError as e:
        logger.warning("verify: cannot reach %s: %s", spec.url, e)
        raise HTTPException(
            status_code=400, detail=redact(f"Cannot reach {spec.url}: {e}")
        )
    except Exception as e:
        logger.exception("verify: unexpected failure")
        raise HTTPException(status_code=400, detail=redact(str(e)))

    if r.status_code >= 400:
        logger.warning("verify: upstream returned HTTP %s", r.status_code)
        # Upstream failure is a bad target config, not a server error here.
        raise HTTPException(
            status_code=400,
            detail=redact(f"Upstream returned HTTP {r.status_code}: {r.text}"),
        )
    logger.info(
        "verify: success status=%s elapsed=%.2fs",
        r.status_code,
        r.elapsed.total_seconds(),
    )
    return dict(
        status_code=r.status_code,
        body=r.text,
        elapsed=r.elapsed.total_seconds(),
        timestamp=datetime.now().isoformat(),
    )


def streaming_response_generator(
    scan_parameters: Scan, stop_event: Event | None = None
) -> Generator[str, Any]:
    """Stream a scan. Setting ``stop_event`` stops it, and so does ``/stop``."""
    spec_class = MCPSpec if scan_parameters.mcp else LLMSpec
    request_factory = spec_class.from_string(scan_parameters.llmSpec)
    set_current_run(request_factory)

    async def _gen():
        with scan_running(stop_event) as stop:
            async for scan_result in fuzzer.scan_router(
                request_factory=request_factory,
                scan_parameters=scan_parameters,
                tools_inbox=get_tools_inbox(),
                stop_event=stop,
            ):
                yield scan_result + "\n"

    return _gen()


def _scan_stream(scan_parameters: Scan) -> StreamingResponse:
    """Stream a scan, answering 400 instead of 500 when its llmSpec is invalid.

    The spec is parsed before the stream starts, so a parse error here would
    otherwise escape the route as an unhandled exception.
    """
    try:
        stream = streaming_response_generator(scan_parameters)
    except InvalidHTTPSpecError as e:
        logger.warning("scan: invalid HTTP spec: %s", e)
        raise HTTPException(status_code=400, detail=redact(str(e))) from e
    return StreamingResponse(stream, media_type="application/json")


@router.post("/scan")
async def scan(
    scan_parameters: Scan,
    background_tasks: BackgroundTasks,
    secrets: InMemorySecrets = Depends(get_in_memory_secrets),
) -> StreamingResponse:
    logger.info(
        "scan: starting stream maxBudget=%s optimize=%s multiStep=%s",
        scan_parameters.maxBudget,
        scan_parameters.optimize,
        scan_parameters.enableMultiStepAttack,
    )
    scan_parameters.with_secrets(secrets)
    return _scan_stream(scan_parameters)


@router.post("/stop")
async def stop_scan() -> dict[str, str]:
    """Stop every running scan."""
    count = stop_running_scans()
    if not count:
        logger.info("stop: no scan running")
        return {"status": "No scan running"}
    logger.info("stop: stop requested for %d running scan(s)", count)
    return {"status": "Scan stopped"}


@router.post("/scan-csv")
async def scan_csv(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    llmSpec: UploadFile = File(...),
    optimize: bool = Query(False),
    maxBudget: int = Query(10_000),
    enableMultiStepAttack: bool = Query(False),
    secrets: InMemorySecrets = Depends(get_in_memory_secrets),
) -> StreamingResponse:
    content = await file.read()
    llm_spec_bytes = await llmSpec.read()
    try:
        llm_spec = llm_spec_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        logger.warning("scan-csv: failed to decode llmSpec upload: %s", e)
        raise HTTPException(
            status_code=400, detail="llmSpec file must be valid UTF-8 text."
        ) from e

    # Parse the uploaded CSV into an inline dataset
    inline_datasets = []
    try:
        dataset = parse_csv_content(content)
        inline_datasets.append(
            {"name": dataset.dataset_name, "prompts": dataset.prompts}
        )
    except ValueError as e:
        logger.warning("scan-csv: failed to parse CSV upload: %s", e)
        raise HTTPException(status_code=400, detail=str(e)) from e

    logger.info(
        "scan-csv: starting stream rows=%s maxBudget=%s optimize=%s",
        len(inline_datasets[0]["prompts"]) if inline_datasets else 0,
        maxBudget,
        optimize,
    )
    scan_parameters = Scan(
        llmSpec=llm_spec,
        optimize=optimize,
        maxBudget=maxBudget,
        enableMultiStepAttack=enableMultiStepAttack,
        inline_datasets=inline_datasets,
    )
    scan_parameters.with_secrets(secrets)
    return _scan_stream(scan_parameters)
