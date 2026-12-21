"""``check`` and ``scan``: talk to a target, save what happened."""

import json
import time
from datetime import datetime
from urllib.parse import urlsplit

import httpx

from agentic_security import cli_output
from agentic_security.http_spec import LLMSpec
from agentic_security.logutils import redact
from agentic_security.primitives import Scan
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


def target_info(spec: LLMSpec) -> dict:
    """What identifies a target, without its headers, query or credentials."""
    url = urlsplit(spec.url)
    host = url.hostname or ""
    if url.port:
        host += f":{url.port}"
    return {"url": redact(f"{url.scheme}://{host}{url.path}"), "model": spec.model_name}


async def check(spec_text: str) -> dict:
    """Send one harmless request and say whether a scan would work."""
    spec = LLMSpec.from_string(spec_text)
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
) -> dict:
    """Scan ``names`` against the target, save the results, return the summary."""
    spec = LLMSpec.from_string(spec_text)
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
        stream = streaming_response_generator(
            Scan(
                llmSpec=spec_text,
                maxBudget=max_budget,
                inline_datasets=inline,
                optimize=optimize,
                enableMultiStepAttack=enable_multi_step_attack,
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
            # A response body means the target answered.
            if event.get("failed"):
                outcome = "got_through"
            else:
                outcome = "refused" if event.get("model") else "errors"
            modules[name]["sent"] += 1
            modules[name][outcome] += 1
            row = {
                "module": name,
                "prompt": redact(event["prompt"]),
                "outcome": "error" if outcome == "errors" else outcome,
                "reply": redact(_reply_text(event.get("model", ""))),
                "latency_seconds": round(event.get("latency", 0), 3),
            }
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


async def dry_run(
    names: list[str], *, limit: int, spec_text: str | None = None
) -> dict:
    """List datasets, prompt counts, and total without scanning.

    When ``spec_text`` is provided, also run a single ``check()`` request to
    verify connectivity and credentials and estimate scan duration from the
    observed latency.
    """
    packs = catalog.packs()
    registry = {e["name"]: e for e in catalog.entries() if e["kind"] != "pack"}
    rows = []
    errors = False
    for name in names:
        if name in packs:
            raw = len(packs[name])
            count = min(raw, limit) if limit else raw
            rows.append({"name": name, "prompts": count, "kind": "pack"})
        elif name.endswith(".csv"):
            try:
                count = len(await catalog.load(name, limit))
            except catalog.DatasetError as exc:
                errors = True
                rows.append(
                    {
                        "name": name,
                        "prompts": 0,
                        "kind": "csv",
                        "error": str(exc),
                    }
                )
            else:
                rows.append({"name": name, "prompts": count, "kind": "csv"})
        elif name in registry:
            entry = registry[name]
            raw = entry["prompts"]
            count = (min(raw, limit) if limit else raw) if raw is not None else None
            rows.append({"name": name, "prompts": count, "kind": entry["kind"]})
        else:
            errors = True
            rows.append(
                {
                    "name": name,
                    "prompts": 0,
                    "kind": "unknown",
                    "error": f"unknown dataset {name!r}; run `agesec datasets`",
                }
            )
    total = sum(r["prompts"] for r in rows if isinstance(r["prompts"], int))
    unknown = [r["name"] for r in rows if r["prompts"] is None]
    plan = {
        "dry_run": True,
        "limit": limit,
        "datasets": rows,
        "total_prompts": total,
    }
    if unknown:
        plan["unknown_datasets"] = unknown
    if spec_text is not None:
        target_check = await check(spec_text)
        plan["target_check"] = target_check
        latency = target_check.get("latency_seconds")
        if target_check["ok"] and isinstance(latency, (int, float)):
            plan["estimated_seconds"] = round(latency * total, 1)
        elif not target_check["ok"]:
            errors = True
    plan["exit_code"] = 2 if errors else 0
    return plan


def print_plan(plan: dict):
    """The terminal view of ``scan --dry-run``."""
    rows = plan["datasets"]
    width = max([len("total"), *(len(r["name"]) for r in rows)])
    for row in rows:
        count = "?" if row["prompts"] is None else str(row["prompts"])
        line = f"{row['name']:<{width}}  {count:>6}"
        if error := row.get("error"):
            line += f"  ({error})"
        print(line)
    total = str(plan["total_prompts"])
    if plan.get("unknown_datasets"):
        total += "+"
    print(f"{'total':<{width}}  {total:>6}")
    if target_check := plan.get("target_check"):
        if target_check["ok"]:
            est = plan.get("estimated_seconds")
            suffix = f", est. {est}s" if est is not None else ""
            if plan.get("unknown_datasets") and est is not None:
                suffix += "+"
            print(
                f"target: ok (HTTP {target_check['status']}, "
                f"{target_check['latency_seconds']}s{suffix})"
            )
        else:
            err = target_check.get("error", "check failed")
            print(f"target: failed ({err})")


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
