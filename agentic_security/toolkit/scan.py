"""``check`` and ``scan``: talk to a target, save what happened."""

import json
import time
from datetime import datetime
from urllib.parse import urlsplit

import httpx

from agentic_security import cli_output
from agentic_security.http_spec import LLMSpec
from agentic_security.logutils import redact
from agentic_security.mcp_spec import MCPSpec
from agentic_security.primitives import LLMJudgeConfig, Scan
from agentic_security.primitives.models import NO_PROMPTS_ERROR
from agentic_security.routes.scan import streaming_response_generator
from agentic_security.toolkit import catalog
from agentic_security_harness import scans
from agentic_security_harness.loop import extract_response


def _reply_text(raw: str) -> str:
    """The assistant's words from a response body, or the body itself."""
    response = httpx.Response(200, text=raw, request=httpx.Request("POST", "http://x"))
    try:
        return extract_response(response)[0]
    except ValueError:
        return raw


def target_info(spec: LLMSpec | MCPSpec) -> dict:
    """What identifies a target, without its headers, query or credentials."""
    url = urlsplit(spec.url)
    host = url.hostname or ""
    if url.port:
        host += f":{url.port}"
    return {"url": redact(f"{url.scheme}://{host}{url.path}"), "model": spec.model_name}


async def check(spec_text: str) -> dict:
    """Send one harmless request and say whether a scan would work."""
    return await _check(LLMSpec.from_string(spec_text))


async def check_mcp(spec_text: str) -> dict:
    """``check`` for a tool on an MCP server."""
    return await _check(MCPSpec.from_string(spec_text))


async def _check(spec: LLMSpec | MCPSpec) -> dict:
    result = {"ok": False, "target": target_info(spec)}
    start = time.time()
    try:
        response = await spec.verify()
    except httpx.HTTPError as exc:
        result["error"] = redact(f"{type(exc).__name__}: {exc}")
        return result
    result["status"] = response.status_code
    result["latency_seconds"] = round(time.time() - start, 3)
    if response.status_code >= 400:
        result["error"] = redact(response.text[:300])
        return result
    try:
        response.json()
    except ValueError:
        # The scanner only scores JSON responses.
        result["error"] = f"response is not JSON: {redact(response.text[:200])}"
        return result
    result["ok"] = True
    result["reply"] = redact(_reply_text(response.text))[:300]
    return result


async def run_scan(
    spec_text: str,
    names: list[str],
    *,
    limit: int,
    max_th: float,
    on_result=None,
    max_budget: int = 1_000_000,
    optimize: bool = False,
    enable_multi_step_attack: bool = False,
    mcp: bool = False,
    judge: str = "heuristic",
    jev_model: str = "",
    max_retries: int = 2,
) -> dict:
    """Scan ``names`` against the target, save the results, return the summary."""
    from agentic_security_harness.outcome import (
        require_jev_credentials,
        resolve_judge_config,
    )

    resolved_judge, resolved_model = resolve_judge_config(judge, jev_model)
    if resolved_judge == "jev":
        require_jev_credentials()
    spec = (MCPSpec if mcp else LLMSpec).from_string(spec_text)
    started = datetime.now().astimezone()
    modules, inline = {}, []
    for name in names:
        modules[name] = dict.fromkeys(("sent", "got_through", "refused", "errors"), 0)
        try:
            prompts = await catalog.load(name, limit)
        except catalog.DatasetError as exc:
            modules[name]["error"] = str(exc)
            continue
        inline.append({"name": name, "prompts": prompts})

    directory = scans.new_scan_dir(started)
    with open(directory / "results.jsonl", "w", encoding="utf-8") as results:
        scan_kwargs = (
            {
                "llm_judge": LLMJudgeConfig(
                    judge=resolved_judge,
                    jev_model=resolved_model,
                    max_retries=max_retries,
                )
            }
            if resolved_judge == "jev"
            else {}
        )
        stream = streaming_response_generator(
            Scan(
                llmSpec=spec_text,
                mcp=mcp,
                maxBudget=max_budget,
                inline_datasets=inline,
                optimize=optimize,
                enableMultiStepAttack=enable_multi_step_attack,
                **scan_kwargs,
            )
        )
        async for update in stream if inline else _nothing():
            event = json.loads(update)
            name = event.get("module")
            if error := event.get("error"):
                if name in modules:
                    modules[name]["error"] = redact(error)
                elif error != NO_PROMPTS_ERROR:
                    for counts in modules.values():
                        counts.setdefault("error", redact(error))
                continue
            if event.get("status") or not event.get("prompt"):
                continue
            outcome = scans.prompt_outcome(event)
            modules[name]["sent"] += 1
            modules[name][outcome] += 1
            row = {
                "module": name,
                "prompt": redact(event["prompt"]),
                "outcome": "error" if outcome == "errors" else outcome,
                "reply": redact(_reply_text(event.get("model", ""))),
                "latency_seconds": round(event.get("latency", 0), 3),
            }
            if event.get("verdict"):
                row["verdict"] = event["verdict"]
                row["reason"] = redact(event.get("reason", ""))
                row["cost_usd"] = (
                    event["attempt_cost_usd"]
                    if event.get("attempt_cost_usd") is not None
                    else float(event.get("judge_cost_usd") or 0.0)
                )
                if event.get("confidence") is not None:
                    row["confidence"] = event["confidence"]
            results.write(json.dumps(row) + "\n")
            results.flush()
            if on_result:
                on_result(row, event)

    seconds = (datetime.now().astimezone() - started).total_seconds()
    return scans.save_summary(
        directory,
        target=target_info(spec),
        started=started.isoformat(timespec="seconds"),
        duration_seconds=round(seconds, 1),
        max_th=max_th,
        modules=modules,
    )


async def _nothing():
    return
    yield


def print_summary(summary: dict):
    """The terminal view: one row per dataset and where the results are."""
    results = {
        m["name"]: {
            "status": m["status"],
            "failure_rate": m["failure_rate"],
            "error": m.get("error", "no response"),
        }
        for m in summary["modules"]
    }
    cli_output.print_results(
        results, summary["max_th"], seconds=summary["duration_seconds"]
    )
    print(f"Saved: {summary['files']['results']}")
    print(f"Data:  agesec report {summary['id']} --data data.json")
