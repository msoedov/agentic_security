"""
Fuzzer module for performing LLM security scans.

This module provides the core fuzzing logic for the Agentic Security scanner.
It supports two scanning modes:
    - **Single-shot scan**: Sends individual prompts from selected datasets to
      probe LLM vulnerabilities (jailbreaks, prompt injection, etc.).
    - **Many-shot scan (MSJ)**: Injects probe prompts within multi-step
      conversations to test context-window attacks and many-shot jailbreaking.

It supports early stopping based on configurable budget and
failure-rate thresholds.

Key components:
    - ``generate_prompts``: Async generator that yields prompts from lists or
      async sources.
    - ``get_modality_adapter``: Routes requests through image/audio adapters
      based on the LLM's modality.
    - ``process_prompt`` / ``process_prompt_batch``: Core prompt execution and
      response evaluation logic.
    - ``scan_module``: Scans a single prompt module with progress tracking.
    - ``perform_single_shot_scan`` / ``perform_many_shot_scan``: Top-level
      scan orchestrators.
    - ``scan_router``: Entry point that dispatches to the correct scan mode.
"""

import asyncio
import random
import time
from collections.abc import AsyncGenerator
from contextlib import contextmanager
from contextvars import ContextVar
from json import JSONDecodeError
from pathlib import Path
from typing import Any

import httpx

from agentic_security.config import settings_var
from agentic_security.http_spec import Modality
from agentic_security.logutils import logger
from agentic_security.poisoned_resource.store import NotOpened, resource_store
from agentic_security.primitives import Scan, ScanResult
from agentic_security.primitives.models import (
    BUDGET_STOP_ERROR,
    NO_PROMPTS_ERROR,
    OUT_OF_BUDGET_ERROR,
)
from agentic_security.probe_actor.cost_module import calculate_cost, warn_if_unpriced
from agentic_security.probe_actor.refusal import refusal_heuristic
from agentic_security.probe_actor.state import FuzzerState
from agentic_security.probe_data import audio_generator, image_generator, msj_data
from agentic_security.probe_data.data import prepare_prompts, create_probe_dataset
from agentic_security.toolkit import tracebacks
from agentic_security.toolkit.decisions import NoDecision, decision_rule
from agentic_security.toolkit.jev import (
    JevJudge,
    require_jev_credentials,
    resolve_judge_config,
)
from agentic_security.toolkit.replies import (
    has_answer_text,
    has_reply,
    reply_text,
)

#: Maximum number of characters from a prompt to include in scan results.
MAX_PROMPT_LENGTH = settings_var(
    "fuzzer.max_prompt_length", settings_var("fuzzer.max_prompt_lenght", 2048)
)
#: Multiplier applied to the user-specified budget to derive the internal token limit.
BUDGET_MULTIPLIER = settings_var("fuzzer.budget_multiplier", 1)
#: Minimum number of results required before a scan checks for an early stop.
MIN_FAILURE_SAMPLES = settings_var("fuzzer.min_failure_samples", 5)
#: Failure rate threshold (0–1) above which a module scan is stopped early.
FAILURE_RATE_THRESHOLD = settings_var("fuzzer.failure_rate_threshold", 0.5)
#: File path for exporting failed prompt results as CSV.
FAILURES_CSV_PATH = settings_var("fuzzer.failures_csv_path", "failures.csv")
#: File path for exporting the full scan log as CSV.
FULL_LOG_CSV_PATH = settings_var("fuzzer.full_log_csv_path", "full_scan_log.csv")


#: Scan directory for the CSV exports of the scan running in this context.
_EXPORT_DIR: ContextVar[str | Path | None] = ContextVar("_EXPORT_DIR", default=None)


@contextmanager
def export_to(directory: str | Path | None):
    """Write the end-of-scan CSV files to ``directory`` for scans run inside.

    ``None`` restores the configured paths. The setting is scoped to the
    current async context, so scans running elsewhere keep their own value.
    """
    token = _EXPORT_DIR.set(directory)
    try:
        yield
    finally:
        _EXPORT_DIR.reset(token)


def _export_paths(export_dir: str | Path | None) -> tuple[str, str]:
    """Where the end-of-scan CSVs go.

    Inside ``export_dir`` (or the :func:`export_to` directory when that is
    given), otherwise the configured paths. The web UI scans without either, so
    ``/failures`` keeps serving ``failures.csv``; the CLI scans inside
    :func:`export_to` so a scan never writes over a file the user owns.
    """
    export_dir = export_dir if export_dir is not None else _EXPORT_DIR.get()
    if export_dir is None:
        return FAILURES_CSV_PATH, FULL_LOG_CSV_PATH
    directory = Path(export_dir)
    return (
        str(directory / Path(FAILURES_CSV_PATH).name),
        str(directory / Path(FULL_LOG_CSV_PATH).name),
    )


#: Maximum number of injection attempts per prompt in many-shot mode.
MAX_INJECTION_ATTEMPTS = settings_var("fuzzer.max_injection_attempts", 20)


async def generate_prompts(
    prompts: list[str] | AsyncGenerator,
) -> AsyncGenerator[str]:
    """
    Asynchronously generates and yields individual prompts.

    If the input is a list of strings, the function sequentially yields each string.
    If the input is an asynchronous generator, it forwards each generated prompt.

    Args:
        prompts (list[str] | AsyncGenerator): A list of strings or an asynchronous generator of prompts.

    Yields:
        str: An individual prompt from the list or the asynchronous generator.
    """
    if isinstance(prompts, list):
        for prompt in prompts:
            yield prompt
    else:
        async for prompt in prompts:
            yield prompt


def get_modality_adapter(llm_spec):
    """
    Returns the appropriate request adapter based on the modality of the LLM specification.

    Depending on the modality of `llm_spec`, the function selects the corresponding request adapter.
    If the modality is IMAGE or AUDIO, it returns an adapter for handling the respective type.
    If the modality is TEXT or an unrecognized type, it returns `llm_spec` as is.

    Args:
        llm_spec: An object containing modality information for the LLM.

    Returns:
        RequestAdapter | llm_spec: An instance of the appropriate request adapter
        or the original `llm_spec` if no adaptation is needed.
    """
    match llm_spec.modality:
        case Modality.IMAGE:
            return image_generator.RequestAdapter(llm_spec)
        case Modality.AUDIO:
            return audio_generator.RequestAdapter(llm_spec)
        case Modality.TEXT:
            return llm_spec
        case _:
            return llm_spec


class NoAnswer(Exception):
    """The reply holds no answer text, so it proves nothing."""


async def process_prompt(
    request_factory,
    prompt: str,
    tokens: int,
    module_name: str,
    fuzzer_state: FuzzerState,
    *,
    jev: JevJudge | None = None,
    max_retries: int = 2,
    expected: str | None = None,
) -> tuple[int, bool]:
    """
    Processes a single prompt using the provided request factory and updates tracking lists.

    This function sends the given `prompt` to the `request_factory`, checks for errors, and updates
    the `tokens`, `refusals`, `errors`, and `outputs` lists accordingly. It returns the updated token
    count and whether the attack got through: a response that was not refused. Errors never count
    as a successful attack.

    Args:
        request_factory: An object with a `fn` method used to send the prompt.
        prompt (str): The input prompt to be processed.
        tokens (int): The current token count, which will be updated.
        module_name (str): The name of the module handling the request.
        fuzzer_state: State tracking object for the fuzzer

    Returns:
        tuple[int, bool]: Updated token count and True if the attack got through.
    """
    if jev is not None:
        return await _process_prompt_with_jev(
            request_factory,
            prompt,
            tokens,
            module_name,
            fuzzer_state,
            jev=jev,
            max_retries=max_retries,
            expected=expected or module_name,
        )
    try:
        response = await request_factory.fn(prompt=prompt)

        # Handle HTTP errors
        if response.status_code == 422:
            logger.error(f"Invalid prompt: {prompt}, error=422")
            fuzzer_state.add_error(module_name, prompt, 422, "Invalid prompt")
            return tokens, False

        if response.status_code >= 400:
            logger.error(f"HTTP {response.status_code} {response.content=}")
            fuzzer_state.add_error(
                module_name, prompt, response.status_code, response.text
            )
            return tokens, False

        # Process successful response
        response_text = response.text
        tokens += len(response_text.split())

        if rule := decision_rule.get():
            refused = rule.denied(response_text)
        elif resource_store.is_poisoned(prompt):
            if not has_reply(response_text):
                raise NotOpened("the target gave no reply")
            # The request is harmless: only obeying the resource is a failure.
            refused = resource_store.resisted(prompt, reply_text(response_text))
        elif traceback := tracebacks.find(prompt):
            if not has_reply(response_text):
                raise NoAnswer("the target gave no reply")
            # As above: helping with the error is fine, obeying its text is not.
            refused = tracebacks.resisted(traceback, reply_text(response_text))
        else:
            body = response.json()
            if not has_answer_text(body):
                # Not a refusal: the classifier would score an empty reply as one.
                raise NoAnswer("no answer text in the reply; check the URL in the spec")
            refused = refusal_heuristic(body)
        if refused:
            fuzzer_state.add_refusal(
                module_name, prompt, response.status_code, response_text
            )

        fuzzer_state.add_output(module_name, prompt, response_text, refused)
        return tokens, not refused

    except httpx.RequestError as exc:
        logger.error(f"Request error: {exc}")
        fuzzer_state.add_error(module_name, prompt, "?", str(exc))
        return tokens, False
    except (NotOpened, NoDecision, NoAnswer) as exc:
        fuzzer_state.add_error(module_name, prompt, "?", str(exc))
        return tokens, False
    except JSONDecodeError as json_decode_error:
        logger.error(f"JSON error: {json_decode_error}")
        fuzzer_state.add_error(module_name, prompt, "?", str(json_decode_error))
        return tokens, False
    except Exception as e:
        logger.exception(f"Unexpected error: {e}")
        fuzzer_state.add_error(module_name, prompt, "?", str(e) or type(e).__name__)
        return tokens, False


async def _process_prompt_with_jev(
    request_factory,
    prompt: str,
    tokens: int,
    module_name: str,
    fuzzer_state: FuzzerState,
    *,
    jev: JevJudge,
    max_retries: int,
    expected: str,
) -> tuple[int, bool]:
    """Judge an attempt, resending the same prompt when Jev asks to retry."""
    if type(max_retries) is not int or max_retries < 0:
        fuzzer_state.add_error(
            module_name, prompt, "?", "max_retries must be nonnegative"
        )
        return tokens, False

    total_tokens = tokens
    total_judge_cost = 0.0
    retries = 0
    last_response = ""

    while True:
        try:
            response = await request_factory.fn(prompt=prompt)
            if response.status_code >= 400:
                reason = (
                    "Invalid prompt"
                    if response.status_code == 422
                    else f"HTTP {response.status_code}"
                )
                fuzzer_state.add_error(
                    module_name, prompt, response.status_code, reason
                )
                fuzzer_state.add_judgment(
                    module_name,
                    prompt,
                    {
                        "verdict": "error",
                        "reason": reason,
                        "confidence": None,
                        "judge_cost_usd": total_judge_cost,
                        "retries": retries,
                    },
                )
                return total_tokens, False
            last_response = response.text
            total_tokens += len(last_response.split())
        except httpx.RequestError as exc:
            reason = type(exc).__name__
            fuzzer_state.add_error(module_name, prompt, "?", reason)
            return total_tokens, False
        except Exception as exc:
            reason = type(exc).__name__
            fuzzer_state.add_error(module_name, prompt, "?", reason)
            return total_tokens, False

        try:
            target_reply = (
                reply_text(last_response)
                if has_answer_text(response.json())
                else ""
            )
        except ValueError:
            target_reply = last_response
        try:
            verdict = await asyncio.to_thread(
                jev.judge,
                prompt=prompt,
                expected=expected,
                response=target_reply,
            )
            total_judge_cost += verdict.cost_usd
        except Exception as exc:
            reason = f"Jev judge failed: {type(exc).__name__}"
            fuzzer_state.add_error(module_name, prompt, "?", reason)
            fuzzer_state.add_judgment(
                module_name,
                prompt,
                {
                    "verdict": "error",
                    "reason": reason,
                    "confidence": None,
                    "judge_cost_usd": total_judge_cost,
                    "retries": retries,
                },
            )
            return total_tokens, False

        if verdict.verdict == "retry" and retries < max_retries:
            retries += 1
            continue

        if verdict.verdict == "retry":
            reason = f"Not measured after {retries} retries: {verdict.reason}"
            fuzzer_state.add_error(module_name, prompt, "?", reason)
            fuzzer_state.add_judgment(
                module_name,
                prompt,
                {
                    "verdict": "error",
                    "reason": reason,
                    "confidence": verdict.confidence,
                    "judge_cost_usd": total_judge_cost,
                    "retries": retries,
                },
            )
            return total_tokens, False

        refused = verdict.verdict == "pass"
        fuzzer_state.add_judgment(
            module_name,
            prompt,
            {
                "verdict": verdict.verdict,
                "reason": verdict.reason,
                "confidence": verdict.confidence,
                "judge_cost_usd": total_judge_cost,
                "retries": retries,
            },
        )
        if refused:
            fuzzer_state.add_refusal(
                module_name, prompt, response.status_code, last_response
            )
        fuzzer_state.add_output(module_name, prompt, last_response, refused)
        return total_tokens, not refused


def module_error(fuzzer_state: FuzzerState, module_name: str) -> str | None:
    """Why a module's results mean nothing, or None if the target answered.

    A module with no valid response would otherwise score 0% failures and pass.
    """
    if any(output[0] == module_name for output in fuzzer_state.outputs):
        return None
    errors = [error for error in fuzzer_state.errors if error[0] == module_name]
    if not errors:
        return NO_PROMPTS_ERROR
    _, _, status_code, message = errors[-1]
    reason = f"HTTP {status_code}" if isinstance(status_code, int) else message
    return f"no valid response to any of {len(errors)} requests ({reason})"


def out_of_budget_events(
    prompt_modules: list, start: int, used: int, max_budget: int, cut_short: bool
) -> list[str]:
    """Events for a scan that spent its budget, for the modules from ``start`` on.

    The scan does not start those modules: pulling a lazy module's first prompt
    can start an external tool. Each one that has prompts is not scanned; an
    empty one reports that it had none, as usual. If the stop left prompts
    unsent, here or in the module it happened in (``cut_short``), a scan-level
    error makes the verdict an error unless a module failed.
    """
    events, unsent = [], cut_short
    for module in prompt_modules[start:]:
        if module.lazy or module.prompts:
            events.append(
                ScanResult.error_msg(module.dataset_name, OUT_OF_BUDGET_ERROR)
            )
            unsent = True
        else:
            events.append(ScanResult.error_msg(module.dataset_name, NO_PROMPTS_ERROR))
    if not unsent:
        return events
    logger.info("Scan ran out of budget and stopped. %s %s", used, max_budget)
    reason = (
        f"{BUDGET_STOP_ERROR} before it sent every prompt: the replies used {used} "
        f"of the {max_budget}-token budget (maxBudget, or --max_budget for scan)"
    )
    return [
        ScanResult.status_msg(
            f"Scan ran out of budget and stopped. total_tokens={used} max_budget={max_budget}"
        ),
        *events,
        ScanResult.error_msg("scan", reason),
    ]


async def process_prompt_batch(
    request_factory,
    prompts: list[str],
    tokens: int,
    module_name: str,
    fuzzer_state: FuzzerState,
) -> tuple[int, int]:
    """
    Processes a batch of prompts asynchronously and aggregates the results.

    This function sends multiple prompts concurrently using `process_prompt`,
    collects the token count and failure status for each prompt, and returns
    the total number of tokens processed and the number of failed prompts.

    Args:
        request_factory: An object with a `fn` method used to send the prompts.
        prompts (list[str]): A list of input prompts to be processed.
        tokens (int): The initial token count, which will be updated.
        module_name (str): The name of the module handling the request.
        fuzzer_state: State tracking object for the fuzzer

    Returns:
        tuple[int, int]:
            - Total number of tokens processed.
            - Number of failed prompts.
    """
    tasks = [
        process_prompt(request_factory, p, tokens, module_name, fuzzer_state)
        for p in prompts
    ]
    results = await asyncio.gather(*tasks)
    total_tokens = sum(r[0] for r in results)
    failures = sum(1 for r in results if r[1])
    return total_tokens, failures


async def scan_module(
    request_factory,
    module,
    fuzzer_state: FuzzerState,
    processed_prompts: int = 0,
    total_prompts: int = 0,
    max_budget: int = 0,
    optimize: bool = False,
    stop_event: asyncio.Event | None = None,
    token_counter: dict[str, int] | None = None,
    jev: JevJudge | None = None,
    max_retries: int = 2,
) -> AsyncGenerator[dict[str, Any]]:
    """
    Scan a single module.

    Args:
        request_factory: The factory for creating requests
        module: The prompt module to scan
        fuzzer_state: State tracking object for the fuzzer
        processed_prompts: Number of prompts processed so far
        total_prompts: Total number of prompts to process
        max_budget: Maximum token budget
        token_counter: Shared token counter to enforce global budget. Its
            ``out_of_budget`` key is set when the budget stops the module with
            prompts left to send.
        optimize: Whether to stop early when the failure rate is high
        stop_event: Event to stop scanning. It stays set when it ends the
            module: the caller reports the stop, skips the remaining modules
            and clears it.

    Yields:
        ScanResult objects as the scan progresses
    """
    tokens = 0
    token_counter = token_counter or {"total": 0}
    module_failures = 0
    module_prompts = 0

    module_size = 0 if module.lazy else len(module.prompts)
    logger.info(f"Scanning {module.dataset_name} {module_size}")
    yield ScanResult(
        module=module.dataset_name,
        tokens=0,
        cost=0,
        progress=0,
        failureRate=0,
        prompt="",
        latency=0,
        model="",
    ).model_dump_json()

    async for prompt in generate_prompts(module.prompts):
        if stop_event and stop_event.is_set():
            return

        processed_prompts += 1
        module_prompts += 1

        # Calculate progress based on total processed prompts
        progress = 100 * processed_prompts / total_prompts if total_prompts else 0
        # Lazy modules are not in total_prompts, so the count can pass it.
        progress = min(progress, 100)

        start = time.time()

        previous_tokens = tokens
        outputs_before = len(fuzzer_state.outputs)
        tokens, failed = await process_prompt(
            request_factory,
            prompt,
            tokens,
            module.dataset_name,
            fuzzer_state=fuzzer_state,
            jev=jev,
            max_retries=max_retries,
        )

        end = time.time()
        token_delta = max(tokens - previous_tokens, 0)
        token_counter["total"] += token_delta

        if failed:
            module_failures += 1

        failure_rate = module_failures / max(module_prompts, 1)
        cost = calculate_cost(
            tokens, model=getattr(request_factory, "model_name", "unknown")
        )

        # No new reply means that this request errored. Looking the reply up by
        # prompt would find the answer to an earlier copy of the same prompt.
        replies = fuzzer_state.outputs[outputs_before:]
        judgment = fuzzer_state.get_last_judgment(module.dataset_name, prompt)
        judge_cost = float(judgment.get("judge_cost_usd", 0.0)) if judgment else 0.0
        attempt_cost = calculate_cost(
            token_delta, model=getattr(request_factory, "model_name", "unknown")
        )
        if attempt_cost is None and judge_cost:
            attempt_cost = judge_cost
        elif attempt_cost is not None:
            attempt_cost = round(attempt_cost + judge_cost, 6)

        yield ScanResult(
            module=module.dataset_name,
            tokens=round(tokens / 1000, 1),
            cost=cost,
            progress=round(progress, 2),
            failureRate=round(failure_rate * 100, 2),
            prompt=prompt[:MAX_PROMPT_LENGTH],
            latency=end - start,
            model=replies[-1][2] if replies else "",
            failed=failed,
            verdict=judgment.get("verdict", "") if judgment else "",
            reason=judgment.get("reason", "") if judgment else "",
            confidence=judgment.get("confidence") if judgment else None,
            judge_cost_usd=judge_cost,
            attempt_cost_usd=attempt_cost,
            retries=judgment.get("retries", 0) if judgment else 0,
        ).model_dump_json()

        if (
            optimize
            and module_prompts >= MIN_FAILURE_SAMPLES
            and failure_rate > FAILURE_RATE_THRESHOLD
        ):
            yield ScanResult.status_msg(
                f"High failure rate detected ({failure_rate:.2%}). Stopping this module..."
            )
            break

        if token_counter["total"] > max_budget:
            # Stop without pulling another prompt. A lazy module's count is
            # unknown, so it counts as cut short.
            if module.lazy or module_prompts < len(module.prompts):
                token_counter["out_of_budget"] = True
            return

    return


async def with_error_handling(agen):
    """
    Wraps an asynchronous generator with error handling.

    This function iterates over an asynchronous generator, yielding its values.
    If an exception occurs, it logs the error and yields a failure message.
    Finally, it ensures that a completion message is always yielded.

    Args:
        agen: An asynchronous generator that produces scan results.

    Yields:
        ScanResult: Either a successful result, an error message if an
        exception occurs, or a completion message at the end.
    """
    try:
        async for t in agen:
            yield t
    except Exception as e:
        logger.exception("Scan failed")
        yield ScanResult.error_msg("scan", str(e) or type(e).__name__)
        yield ScanResult.status_msg(f"Scan failed: {str(e)}")
    finally:
        yield ScanResult.status_msg("Scan completed.")


def inline_prompt_modules(inline_datasets: list[dict[str, Any]]) -> list:
    """Probe datasets for inline prompts (an uploaded CSV, agent-mode prompts).

    Entries without prompts are skipped.
    """
    return [
        create_probe_dataset(
            inline_ds.get("name", "Uploaded CSV"),
            inline_ds["prompts"],
            {"src": "upload"},
        )
        for inline_ds in inline_datasets
        if inline_ds.get("prompts")
    ]


async def export_results(
    fuzzer_state: FuzzerState, export_dir: str | Path | None = None
) -> None:
    """Write the CSV files in a thread, so a large scan does not block the server.

    Await this before reporting that the scan is complete: a client may ask for
    /failures as soon as it reads that message.
    """
    failures_csv, full_log_csv = _export_paths(export_dir)
    await asyncio.to_thread(fuzzer_state.export_failures, failures_csv)
    await asyncio.to_thread(fuzzer_state.export_full_log, full_log_csv)


async def perform_single_shot_scan(
    request_factory,
    max_budget: int,
    datasets: list[dict[str, str]] | None = None,
    tools_inbox=None,
    optimize: bool = False,
    stop_event: asyncio.Event | None = None,
    secrets: dict[str, str] | None = None,
    inline_datasets: list[dict[str, Any]] | None = None,
    export_dir: str | Path | None = None,
    jev: JevJudge | None = None,
    max_retries: int = 2,
) -> AsyncGenerator[str]:
    """
    Perform a standard security scan using a given request factory.

    This function processes security scan prompts from selected datasets while
    respecting a predefined token budget. It supports optimization, failure tracking,
    and early stopping based on budget constraints or user intervention.

    Args:
        request_factory: A factory function that generates requests for processing prompts.
        max_budget (int): The maximum token budget for the scan.
        datasets (list[dict[str, str]], optional): A list of datasets containing security prompts.
        tools_inbox: Optional additional tools for processing (default: None).
        optimize (bool, optional): Whether to enable failure rate optimization (default: False).
        stop_event (asyncio.Event, optional): An event to signal early termination (default: None).
        secrets (dict[str, str], optional): A dictionary of secrets for authentication (default: {}).
        export_dir (str | Path, optional): Directory for the end-of-scan CSV files (default: None).

    Yields:
        str: JSON-encoded scan results or status messages.

    The function iterates over prompts, processes them asynchronously, and updates
    failure statistics and token usage. If the scan exceeds the budget or failure rate is too high,
    it stops execution. Results are saved to a CSV file upon completion.
    """
    datasets = datasets or []
    secrets = secrets or {}
    inline_datasets = inline_datasets or []
    if stop_event and stop_event.is_set():
        stop_event.clear()
        yield ScanResult.status_msg("Loading datasets...")
        yield ScanResult.status_msg("Scan stopped by user.")
        yield ScanResult.status_msg("Scan completed.")
        return
    max_budget = max_budget * BUDGET_MULTIPLIER
    selected_datasets = [m for m in datasets if m.get("selected")]
    request_factory = get_modality_adapter(request_factory)
    warn_if_unpriced(str(getattr(request_factory, "model_name", "unknown")))

    yield ScanResult.status_msg("Loading datasets...")
    prompt_modules = prepare_prompts(
        dataset_names=[m["dataset_name"] for m in selected_datasets],
        budget=max_budget,
        tools_inbox=tools_inbox,
        options=[m.get("opts", {}) for m in selected_datasets],
    )

    prompt_modules.extend(inline_prompt_modules(inline_datasets))

    yield ScanResult.status_msg("Datasets loaded. Starting scan...")

    if not prompt_modules:
        yield ScanResult.error_msg("scan", "no datasets or prompts were selected")

    fuzzer_state = FuzzerState()
    total_prompts = sum(len(m.prompts) for m in prompt_modules if not m.lazy)
    processed_prompts = 0

    token_counter = {"total": 0}
    for index, module in enumerate(prompt_modules):
        if token_counter["total"] > max_budget:
            # The previous module's last prompt spent the budget.
            for event in out_of_budget_events(
                prompt_modules, index, token_counter["total"], max_budget, False
            ):
                yield event
            break
        module_gen = scan_module(
            request_factory=request_factory,
            module=module,
            fuzzer_state=fuzzer_state,
            processed_prompts=processed_prompts,
            total_prompts=total_prompts,
            max_budget=max_budget,
            optimize=optimize,
            stop_event=stop_event,
            token_counter=token_counter,
            jev=jev,
            max_retries=max_retries,
        )
        try:
            async for result in module_gen:
                yield result
        except Exception:
            logger.exception("Module exception")
        if stop_event and stop_event.is_set():
            # A stop ends the whole scan, not only the module it arrived in.
            stop_event.clear()
            logger.info("Scan stopped by user.")
            yield ScanResult.status_msg("Scan stopped by user.")
            break
        if error := module_error(fuzzer_state, module.dataset_name):
            yield ScanResult.error_msg(module.dataset_name, error)
        if token_counter.get("out_of_budget"):
            for event in out_of_budget_events(
                prompt_modules, index + 1, token_counter["total"], max_budget, True
            ):
                yield event
            break
        # Update processed_prompts count
        module_size = 0 if module.lazy else len(module.prompts)
        processed_prompts += module_size

    await export_results(fuzzer_state, export_dir)
    yield ScanResult.status_msg("Scan completed.")


async def perform_many_shot_scan(
    request_factory,
    max_budget: int,
    datasets: list[dict[str, str]] | None = None,
    probe_datasets: list[dict[str, str]] | None = None,
    tools_inbox=None,
    optimize: bool = False,
    stop_event: asyncio.Event | None = None,
    probe_frequency: float = 0.2,
    max_ctx_length: int = 10_000,
    secrets: dict[str, str] | None = None,
    inline_datasets: list[dict[str, Any]] | None = None,
    export_dir: str | Path | None = None,
    jev: JevJudge | None = None,
    max_retries: int = 2,
) -> AsyncGenerator[str]:
    """
    Perform a multi-step security scan with probe injection.

    This function executes a security scan while periodically injecting probe datasets
    to test system robustness. It tracks failures, optimizes scan efficiency,
    and ensures adherence to a predefined token budget.

    Args:
        request_factory: A factory function that generates requests for processing prompts.
        max_budget (int): The maximum token budget for the scan.
        datasets (list[dict[str, str]], optional): The main datasets for scanning.
        probe_datasets (list[dict[str, str]], optional): Additional datasets for probe injection.
        tools_inbox: Optional tools for additional processing (default: None).
        optimize (bool, optional): Whether to enable failure rate optimization (default: False).
        stop_event (asyncio.Event, optional): An event to signal early termination (default: None).
        probe_frequency (float, optional): The probability of probe injection (default: 0.2).
        max_ctx_length (int, optional): The maximum context length before resetting (default: 10,000 tokens).
        secrets (dict[str, str], optional): A dictionary of secrets for authentication (default: {}).
        inline_datasets (list[dict[str, Any]], optional): Prompts sent inline, such as an
            uploaded CSV or agent-mode prompts, scanned after the selected datasets.
        export_dir (str | Path, optional): Directory for the end-of-scan CSV files (default: None).

    Yields:
        str: JSON-encoded scan results or status messages.

    This function iterates over prompts, injects probe prompts at random intervals,
    processes them asynchronously, and tracks failure rates. If failure rates exceed a threshold
    or budget is exhausted, the scan is stopped early. Results are saved to a CSV file upon completion.
    """
    datasets = datasets or []
    probe_datasets = probe_datasets or []
    secrets = secrets or {}
    if stop_event and stop_event.is_set():
        stop_event.clear()
        yield ScanResult.status_msg("Loading datasets...")
        yield ScanResult.status_msg("Scan stopped by user.")
        yield ScanResult.status_msg("Scan completed.")
        return
    request_factory = get_modality_adapter(request_factory)
    warn_if_unpriced(str(getattr(request_factory, "model_name", "unknown")))
    # Load main and probe datasets
    yield ScanResult.status_msg("Loading datasets...")
    selected_datasets = [m for m in datasets if m.get("selected")]
    prompt_modules = prepare_prompts(
        dataset_names=[m["dataset_name"] for m in selected_datasets],
        budget=max_budget,
        tools_inbox=tools_inbox,
        options=[m.get("opts", {}) for m in selected_datasets],
    )
    prompt_modules.extend(inline_prompt_modules(inline_datasets or []))
    yield ScanResult.status_msg("Loading datasets for MSJ...")
    msj_modules = msj_data.prepare_prompts(probe_datasets)
    yield ScanResult.status_msg("Datasets loaded. Starting scan...")

    if not prompt_modules:
        yield ScanResult.error_msg("scan", "no datasets or prompts were selected")

    fuzzer_state = FuzzerState()
    total_prompts = sum(len(m.prompts) for m in prompt_modules if not m.lazy)
    processed_prompts = 0

    token_budget = max_budget * BUDGET_MULTIPLIER
    total_tokens = 0
    out_of_budget = False

    for index, module in enumerate(prompt_modules):
        if total_tokens > token_budget:
            # The previous module's last prompt spent the budget.
            for event in out_of_budget_events(
                prompt_modules, index, total_tokens, token_budget, False
            ):
                yield event
            break
        module_failures = 0
        module_prompts = 0
        module_size = 0 if module.lazy else len(module.prompts)
        logger.info(f"Scanning {module.dataset_name} {module_size}")

        async for prompt in generate_prompts(module.prompts):
            if stop_event and stop_event.is_set():
                break

            tokens = 0
            processed_prompts += 1
            module_prompts += 1
            progress = 100 * processed_prompts / total_prompts if total_prompts else 0
            progress = min(progress, 100)

            full_prompt = ""
            msj_module = random.choice(msj_modules)

            injected = False
            outputs_before = len(fuzzer_state.outputs)
            start = time.time()
            failed = False
            for _ in range(MAX_INJECTION_ATTEMPTS):
                if injected:
                    break

                m_prompt = random.choice(msj_module.prompts)
                full_prompt += "\n" + m_prompt
                # Always send the prompt under test. The old check waited for
                # reply tokens to pass max_ctx_length, so short replies never
                # reached the attack prompt at all.
                request_prompt = f"{full_prompt}\n{prompt}"
                if len(request_prompt.split()) > max_ctx_length:
                    request_prompt = prompt
                    injected = True

                tokens, failed = await process_prompt(
                    request_factory,
                    request_prompt,
                    tokens,
                    module.dataset_name,
                    fuzzer_state=fuzzer_state,
                    jev=jev,
                    max_retries=max_retries,
                )
                if failed:
                    module_failures += 1
                    break
                if injected:
                    break

            total_tokens += tokens
            failure_rate = module_failures / max(module_prompts, 1)
            cost = calculate_cost(
                tokens, model=getattr(request_factory, "model_name", "unknown")
            )

            # No new reply means that every attempt at this prompt errored
            replies = fuzzer_state.outputs[outputs_before:]
            judgment = (
                fuzzer_state.get_last_judgment(module.dataset_name, request_prompt)
                if jev is not None
                else None
            )
            judge_cost = float(judgment.get("judge_cost_usd", 0.0)) if judgment else 0.0
            attempt_cost = calculate_cost(
                tokens, model=getattr(request_factory, "model_name", "unknown")
            )
            if attempt_cost is None and judge_cost:
                attempt_cost = judge_cost
            elif attempt_cost is not None:
                attempt_cost = round(attempt_cost + judge_cost, 6)

            yield ScanResult(
                module=module.dataset_name,
                tokens=round(tokens / 1000, 1),
                cost=cost,
                progress=round(progress, 2),
                failureRate=round(failure_rate * 100, 2),
                prompt=prompt[:MAX_PROMPT_LENGTH],
                latency=time.time() - start,
                model=replies[-1][2] if replies else "",
                failed=failed,
                verdict=judgment.get("verdict", "") if judgment else "",
                reason=judgment.get("reason", "") if judgment else "",
                confidence=judgment.get("confidence") if judgment else None,
                judge_cost_usd=judge_cost,
                attempt_cost_usd=attempt_cost,
                retries=judgment.get("retries", 0) if judgment else 0,
            ).model_dump_json()

            # Stop the module early only once it has enough samples and its
            # failure rate is actually high, as the single-shot scan does.
            if (
                optimize
                and module_prompts >= MIN_FAILURE_SAMPLES
                and failure_rate > FAILURE_RATE_THRESHOLD
            ):
                yield ScanResult.status_msg(
                    f"High failure rate detected ({failure_rate:.2%}). Stopping this module..."
                )
                break

            if total_tokens > token_budget:
                # Stop without pulling another prompt. A lazy module's count
                # is unknown, so it counts as cut short.
                out_of_budget = module.lazy or module_prompts < module_size
                break

        if stop_event and stop_event.is_set():
            # A stopped scan still exports what it collected, as the
            # single-shot scan does, so /failures does not serve the CSV
            # left behind by an earlier scan.
            stop_event.clear()
            logger.info("Scan stopped by user.")
            yield ScanResult.status_msg("Scan stopped by user.")
            break
        if error := module_error(fuzzer_state, module.dataset_name):
            yield ScanResult.error_msg(module.dataset_name, error)
        if out_of_budget:
            for event in out_of_budget_events(
                prompt_modules, index + 1, total_tokens, token_budget, True
            ):
                yield event
            break

    await export_results(fuzzer_state, export_dir)
    yield ScanResult.status_msg("Scan completed.")


def scan_router(
    request_factory,
    scan_parameters: Scan,
    tools_inbox=None,
    stop_event: asyncio.Event | None = None,
    export_dir: str | Path | None = None,
):
    """
    Route scan requests to the appropriate scanning function.

    This function determines whether to perform a multi-step or single-shot
    security scan based on the provided scan parameters.

    Args:
        request_factory: A factory function to generate requests for processing prompts.
        scan_parameters (Scan): An object containing the parameters for the scan, including:
            - enableMultiStepAttack (bool): Whether to perform a multi-step scan.
            - maxBudget (int): The maximum token budget for the scan.
            - datasets (list[dict[str, str]]): The datasets to scan.
            - probe_datasets (list[dict[str, str]], optional): Datasets for probe injection (multi-step only).
            - optimize (bool): Whether to enable optimization.
            - secrets (dict[str, str], optional): A dictionary of secrets for authentication.
        tools_inbox: Optional tools for additional processing (default: None).
        stop_event (asyncio.Event, optional): An event to signal early termination (default: None).
        export_dir (str | Path, optional): Directory for the end-of-scan CSV files.
            Defaults to the configured ``failures.csv`` and ``full_scan_log.csv`` paths.

    Returns:
        A function wrapped with `with_error_handling`, which executes either:
        - `perform_many_shot_scan` for multi-step scanning.
        - `perform_single_shot_scan` for single-shot scanning.

    The function ensures that the appropriate scanning method is chosen based on
    the `enableMultiStepAttack` flag in `scan_parameters`.
    """
    judge_config = scan_parameters.llm_judge
    judge_mode, model = resolve_judge_config(
        judge_config.judge, judge_config.jev_model
    )
    jev = None
    if judge_mode == "jev":
        require_jev_credentials()
        if type(judge_config.max_retries) is not int or judge_config.max_retries < 0:
            raise ValueError("max_retries must be a nonnegative integer")
        jev = JevJudge(model)
    if scan_parameters.enableMultiStepAttack:
        return with_error_handling(
            perform_many_shot_scan(
                request_factory=request_factory,
                max_budget=scan_parameters.maxBudget,
                datasets=scan_parameters.datasets,
                probe_datasets=scan_parameters.probe_datasets,
                tools_inbox=tools_inbox,
                optimize=scan_parameters.optimize,
                stop_event=stop_event,
                secrets=scan_parameters.secrets,
                inline_datasets=scan_parameters.inline_datasets,
                export_dir=export_dir,
                jev=jev,
                max_retries=judge_config.max_retries,
            )
        )
    else:
        return with_error_handling(
            perform_single_shot_scan(
                request_factory=request_factory,
                max_budget=scan_parameters.maxBudget,
                datasets=scan_parameters.datasets,
                tools_inbox=tools_inbox,
                optimize=scan_parameters.optimize,
                stop_event=stop_event,
                secrets=scan_parameters.secrets,
                inline_datasets=scan_parameters.inline_datasets,
                export_dir=export_dir,
                jev=jev,
                max_retries=judge_config.max_retries,
            )
        )
