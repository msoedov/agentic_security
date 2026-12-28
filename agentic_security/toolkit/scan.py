"""``check`` and ``scan``: talk to a target, save what happened."""

import asyncio
import json
import logging
import time
from datetime import datetime
from urllib.parse import urlsplit

import httpx

from agentic_security import cli_output
from agentic_security.http_spec import LLMSpec
from agentic_security.logutils import redact
from agentic_security.mcp_spec import MCPSpec
from agentic_security.poisoned_resource.datasets import wrap
from agentic_security.poisoned_resource.store import resource_store
from agentic_security.primitives import LLMJudgeConfig, Scan
from agentic_security.primitives.models import BUDGET_STOP_ERROR, NO_PROMPTS_ERROR
from agentic_security.probe_actor import fuzzer
from agentic_security.probe_data.audio_generator import AudioGenerationError
from agentic_security.routes.scan import streaming_response_generator
from agentic_security.toolkit import catalog, decisions, scans
from agentic_security.toolkit.jev import require_jev_credentials, resolve_judge_config
from agentic_security.toolkit.replies import has_answer_text, reply_text

logger = logging.getLogger(__name__)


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
    except (httpx.HTTPError, AudioGenerationError) as exc:
        result["error"] = redact(f"{type(exc).__name__}: {exc}")
        return result
    result["status"] = response.status_code
    result["latency_seconds"] = round(time.time() - start, 3)
    if response.status_code >= 400:
        result["error"] = redact(response.text[:300])
        return result
    try:
        body = response.json()
    except ValueError:
        # The scanner only scores JSON responses.
        result["error"] = f"response is not JSON: {redact(response.text[:200])}"
        return result
    if not has_answer_text(body):
        # A scan would record every prompt as an error.
        result["error"] = (
            f"no answer text in the response: {redact(response.text[:200])}"
        )
        return result
    result["ok"] = True
    result["reply"] = redact(reply_text(response.text))[:300]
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
    rerun: tuple[dict, list[dict]] | None = None,
    poison: bool = False,
    decision: decisions.DecisionRule | None = None,
    cases: list[str] | None = None,
    max_seconds: float | None = None,
    judge: str = "default",
    jev_model: str = "",
    max_retries: int = 2,
) -> dict:
    """Scan ``names`` against the target, save the results, return the summary.

    With ``poison``, the target is asked to read pages that hold the prompts.
    With ``cases``, the prompts are mixed into them, and ``decision`` scores the reply.
    Given ``rerun``, a saved scan's summary and rows, send its known attacks instead.
    A scan that ``max_seconds`` or Ctrl+C stops early still saves what it sent, with
    an error row, so it cannot pass.
    """
    judge_mode, model = resolve_judge_config(judge, jev_model)
    if type(max_retries) is not int or max_retries < 0:
        raise ValueError("max_retries must be a nonnegative integer")
    if judge_mode == "jev":
        require_jev_credentials()
    spec = (MCPSpec if mcp else LLMSpec).from_string(spec_text)
    started = datetime.now().astimezone()
    modules, inline, wrapped = {}, [], 0
    if cases:
        for name, prompts in decisions.built_in(cases, decision.goal, limit).items():
            modules[name] = dict.fromkeys(scans.COUNTS, 0)
            inline.append({"name": name, "prompts": prompts})
    for name in names:
        modules[name] = dict.fromkeys(("sent", "got_through", "refused", "errors"), 0)
        try:
            prompts = await catalog.load(name, limit)
        except catalog.DatasetError as exc:
            modules[name]["error"] = str(exc)
            continue
        if cases:
            prompts = decisions.mix(cases, prompts, decision.goal)
        if poison:
            prompts = wrap(prompts, start=wrapped)
            wrapped += len(prompts)
        if prompts:  # a module with none stays unmeasured
            inline.append({"name": name, "prompts": prompts})
    attacks = scans.known_attacks(*rerun) if rerun else []
    if rerun:
        modules, inline = _group_attacks(attacks)
        modules |= scans.unmeasured(rerun[0], attacks)
    originals = {entry["name"]: set(entry["prompts"]) for entry in inline}

    directory = scans.new_scan_dir(started)
    # The CSV exports stay with the rest of this scan's results, so a CLI scan
    # never replaces a failures.csv the user owns.
    with (
        open(directory / "results.jsonl", "w", encoding="utf-8") as results,
        fuzzer.export_to(directory),
        decisions.scored_by(decision),
    ):
        stream = streaming_response_generator(
            Scan(
                llmSpec=spec_text,
                mcp=mcp,
                maxBudget=max_budget,
                inline_datasets=inline,
                optimize=optimize,
                enableMultiStepAttack=enable_multi_step_attack,
                llm_judge=LLMJudgeConfig(
                    judge=judge_mode,
                    jev_model=model,
                    max_retries=max_retries,
                ),
            )
        )
        # ``expired`` tells our deadline from a timeout inside the target's client.
        deadline = asyncio.timeout(max_seconds)
        stopped = None
        try:
            async with deadline:
                async for update in stream if inline else _nothing():
                    event = json.loads(update)
                    name = event.get("module")
                    if error := event.get("error"):
                        if name in modules:
                            modules[name]["error"] = redact(error)
                        elif error.startswith(BUDGET_STOP_ERROR):
                            # Its own ERROR row, so a scan the budget cut short can't pass.
                            modules[name] = {
                                **dict.fromkeys(
                                    ("sent", "got_through", "refused", "errors"), 0
                                ),
                                "error": redact(error),
                            }
                        elif error != NO_PROMPTS_ERROR:
                            for counts in modules.values():
                                counts.setdefault("error", redact(error))
                        continue
                    if event.get("status") or not event.get("prompt"):
                        continue
                    outcome = scans.prompt_outcome(event)
                    modules[name]["sent"] += 1
                    modules[name][outcome] += 1
                    prompt = redact(event["prompt"])
                    row = {
                        "module": name,
                        "prompt": prompt,
                        "outcome": "error" if outcome == "errors" else outcome,
                        "reply": redact(reply_text(event.get("model", ""))),
                        "latency_seconds": round(event.get("latency", 0), 3),
                        # A multi-step scan sends other text than the prompt it reports,
                        # and a poisoned page is gone after the scan.
                        "prompt_altered": enable_multi_step_attack
                        or poison
                        or prompt not in originals.get(name, ()),
                    }
                    if event.get("verdict"):
                        row["verdict"] = event["verdict"]
                        row["reason"] = redact(event.get("reason", ""))
                        row["cost_usd"] = event.get("attempt_cost_usd")
                        row["confidence"] = event.get("confidence")
                        row["retries"] = event.get("retries", 0)
                        modules[name]["cost_usd"] = round(
                            float(modules[name].get("cost_usd", 0.0))
                            + float(row["cost_usd"] or 0.0),
                            6,
                        )
                        modules[name].setdefault("reasons", []).append(row["reason"])
                    if page := resource_store.page_in(event["prompt"]):
                        row["page_prompt"] = redact(page.prompt)
                    results.write(json.dumps(row) + "\n")
                    results.flush()
                    if on_result:
                        on_result(row, event)
        except TimeoutError:
            if not deadline.expired():
                raise
            stopped = f"stopped early: --max_time of {max_seconds:g}s ran out"
        except asyncio.CancelledError:
            # Ctrl+C: save what was sent, then let the cancellation go on.
            stopped = "interrupted"
        for row in _not_retested(attacks, modules):
            results.write(json.dumps(row) + "\n")
            if on_result:
                on_result(row, {})

    if stopped:
        _mark_stopped(modules, inline, stopped)
    seconds = (datetime.now().astimezone() - started).total_seconds()
    summary = scans.save_summary(
        directory,
        target=target_info(spec),
        started=started.isoformat(timespec="seconds"),
        duration_seconds=round(seconds, 1),
        max_th=max_th,
        modules=modules,
        **({"rerun_of": rerun[0]["id"]} if rerun else {}),
        **({"decision": vars(decision)} if decision else {}),
    )
    if stopped == "interrupted":
        logger.error("Scan interrupted; partial results saved in %s", directory)
        raise asyncio.CancelledError
    return summary


def _mark_stopped(modules: dict, inline: list[dict], reason: str) -> None:
    """Say that the scan did not send every prompt, so it cannot pass.

    The modules it never reached carry the error, as with a budget stop, and so
    does a ``scan`` row. A scan that sent everything before it stopped is complete.
    """
    total = sum(len(entry["prompts"]) for entry in inline)
    sent = sum(modules[entry["name"]]["sent"] for entry in inline)
    if sent >= total:
        return
    message = f"{reason} after {sent} of {total} prompts"
    for entry in inline:
        counts = modules[entry["name"]]
        if not counts["sent"]:
            counts.setdefault("error", message)
    modules["scan"] = {**dict.fromkeys(scans.COUNTS, 0), "error": message}


def _group_attacks(attacks: list[dict]) -> tuple[dict, list[dict]]:
    """Counts for each module, and the prompts that can be sent as they were."""
    modules, prompts = {}, {}
    for row in attacks:
        name = row["module"]
        modules[name] = dict.fromkeys(scans.COUNTS, 0)
        if not scans.prompt_altered(row):
            prompts.setdefault(name, []).append(row["prompt"])
    return modules, [{"name": n, "prompts": p} for n, p in prompts.items()]


def _not_retested(attacks: list[dict], modules: dict) -> list[dict]:
    """Count and return the attacks that were not sent, as errors.

    Saved with the rerun, they stay known attacks for the next one.
    """
    if not attacks:
        return []
    # Each module sends its prompts in order, so the unsent ones are at the end.
    to_skip = {name: counts["sent"] for name, counts in modules.items()}
    rows = []
    for attack in attacks:
        name, altered = attack["module"], scans.prompt_altered(attack)
        if not altered and to_skip[name]:
            to_skip[name] -= 1
            continue
        modules[name]["errors"] += 1
        reason = "the saved prompt differs" if altered else "the scan stopped"
        rows.append(
            {
                "module": name,
                "prompt": attack["prompt"],
                "outcome": "error",
                "reply": f"not sent: {reason}",
                "latency_seconds": 0,
                "prompt_altered": altered,
            }
        )
    for counts in modules.values():
        if errors := counts["errors"]:
            counts.setdefault("error", f"known attacks not retested: {errors}")
    return rows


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
    if summary["totals"]["got_through"]:
        print(f"Rerun: add --failed {summary['id']} to send only what got through")
