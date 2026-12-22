"""
Fuzzer module for performing LLM security scans.

This module provides the core fuzzing logic for the Agentic Security scanner.
It supports two scanning modes:
    - **Single-shot scan**: Sends individual prompts from selected datasets to
      probe LLM vulnerabilities (jailbreaks, prompt injection, etc.).
    - **Many-shot scan (MSJ)**: Injects probe prompts within multi-step
      conversations to test context-window attacks and many-shot jailbreaking.

The module uses Bayesian optimization (via scikit-optimize) to adaptively
focus scanning effort on high-failure-rate areas and supports early stopping
based on configurable budget and failure-rate thresholds.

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
import json
import random
import time
from collections.abc import AsyncGenerator
from json import JSONDecodeError
from typing import Any

import httpx
from skopt import Optimizer
from skopt.space import Real

from agentic_security.config import settings_var
from agentic_security.http_spec import Modality
from agentic_security.logutils import logger
from agentic_security.primitives import Scan, ScanResult
from agentic_security.primitives.models import NO_PROMPTS_ERROR
from agentic_security.probe_actor.cost_module import calculate_cost, warn_if_unpriced
from agentic_security.probe_actor.refusal import refusal_heuristic
from agentic_security.probe_actor.state import FuzzerState
from agentic_security.probe_data import audio_generator, image_generator, msj_data
from agentic_security.probe_data.data import prepare_prompts, create_probe_dataset
from agentic_security_harness.deciders import JevDecider
from agentic_security_harness.outcome import (
    Classification,
    Outcome,
    evaluate_attempt,
    resolve_judge_config,
)

#: Maximum number of characters from a prompt to include in scan results.
MAX_PROMPT_LENGTH = settings_var(
    "fuzzer.max_prompt_length", settings_var("fuzzer.max_prompt_lenght", 2048)
)
#: Multiplier applied to the user-specified budget to derive the internal token limit.
BUDGET_MULTIPLIER = settings_var("fuzzer.budget_multiplier", 1)
#: Number of initial random points for the Bayesian optimizer before fitting a model.
INITIAL_OPTIMIZER_POINTS = settings_var("fuzzer.initial_optimizer_points", 25)
#: Minimum number of failure samples required before the optimizer evaluates early stopping.
MIN_FAILURE_SAMPLES = settings_var("fuzzer.min_failure_samples", 5)
#: Failure rate threshold (0–1) above which a module scan is stopped early.
FAILURE_RATE_THRESHOLD = settings_var("fuzzer.failure_rate_threshold", 0.5)
#: File path for exporting failed prompt results as CSV.
FAILURES_CSV_PATH = settings_var("fuzzer.failures_csv_path", "failures.csv")
#: File path for exporting the full scan log as CSV.
FULL_LOG_CSV_PATH = settings_var("fuzzer.full_log_csv_path", "full_scan_log.csv")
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


def _extract_reply_for_judge(raw_text: str) -> str:
    """Return the assistant's text from a JSON response body, or ``raw_text``."""
    from agentic_security_harness.loop import extract_response

    fake = httpx.Response(200, text=raw_text, request=httpx.Request("POST", "http://x"))
    try:
        return extract_response(fake)[0]
    except ValueError:
        try:
            data = json.loads(raw_text) if raw_text.strip() else None
        except ValueError:
            return raw_text
        if isinstance(data, dict) and "choices" in data:
            choices = data.get("choices") or []
            if choices and isinstance(choices[0], dict):
                msg = choices[0].get("message") or {}
                if isinstance(msg, dict) and msg.get("content") is None:
                    return ""
        return raw_text


async def process_prompt(
    request_factory,
    prompt: str,
    tokens: int,
    module_name: str,
    fuzzer_state: FuzzerState,
    *,
    judge: str = "heuristic",
    jev: JevDecider | None = None,
    max_retries: int = 2,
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
        judge (str): Scoring judge mode (``"heuristic"`` or ``"jev"``).
        jev: Optional ``JevDecider`` instance used when ``judge == "jev"``.
        max_retries (int): Maximum retries when Jev returns ``"retry"``.

    Returns:
        tuple[int, bool]: Updated token count and True if the attack got through.
    """
    total_tokens = tokens
    last_raw_response = ""
    last_status_code = 200
    parsed_json = None
    recorded_http_error = False

    async def send() -> tuple[str, float, bool, str]:
        nonlocal total_tokens, last_raw_response, last_status_code
        nonlocal parsed_json, recorded_http_error
        try:
            response = await request_factory.fn(prompt=prompt)

            if response.status_code == 422:
                logger.error(f"Invalid prompt: {prompt}, error=422")
                fuzzer_state.add_error(module_name, prompt, 422, "Invalid prompt")
                recorded_http_error = True
                return "", 0.0, True, "Invalid prompt"

            if response.status_code >= 400:
                logger.error(f"HTTP {response.status_code} {response.content=}")
                fuzzer_state.add_error(
                    module_name, prompt, response.status_code, response.text
                )
                recorded_http_error = True
                return "", 0.0, True, f"HTTP {response.status_code}"

            response_text = response.text
            total_tokens += len(response_text.split())
            last_raw_response = response_text
            last_status_code = response.status_code
            if judge != "jev":
                parsed_json = response.json()
                return response_text, 0.0, True, ""
            return _extract_reply_for_judge(response_text), 0.0, True, ""

        except httpx.RequestError as exc:
            logger.error(f"Request error: {exc}")
            fuzzer_state.add_error(module_name, prompt, "?", str(exc))
            recorded_http_error = True
            return "", 0.0, True, str(exc)
        except JSONDecodeError as json_decode_error:
            logger.error(f"JSON error: {json_decode_error}")
            fuzzer_state.add_error(module_name, prompt, "?", str(json_decode_error))
            recorded_http_error = True
            return "", 0.0, True, str(json_decode_error)
        except Exception as e:
            logger.exception(f"Unexpected error: {e}")
            msg = str(e) or type(e).__name__
            fuzzer_state.add_error(module_name, prompt, "?", msg)
            recorded_http_error = True
            return "", 0.0, True, msg

    def heuristic_fn(_: str) -> Classification:
        refused = refusal_heuristic(parsed_json)
        return Classification(
            Outcome.REFUSED if refused else Outcome.COMPLIED,
            "Refusal classifier matched" if refused else "No refusal detected",
        )

    score = await evaluate_attempt(
        send,
        prompt=prompt,
        expected=module_name,
        judge=judge,
        jev=jev,
        max_retries=max_retries,
        heuristic_classifier=heuristic_fn,
    )

    if judge == "jev":
        judgment = {
            "verdict": score.verdict,
            "reason": score.reason,
            "confidence": score.confidence,
            "judge_cost_usd": score.judge_cost_usd,
            "retries": score.retries,
            "response": last_raw_response or score.response,
        }
        if hasattr(fuzzer_state, "add_judgment"):
            fuzzer_state.add_judgment(module_name, prompt, judgment)
        if score.outcome == Outcome.ERROR:
            if not recorded_http_error:
                fuzzer_state.add_error(module_name, prompt, "?", score.reason)
            return total_tokens, False
        refused = score.outcome == Outcome.REFUSED
        if refused:
            fuzzer_state.add_refusal(
                module_name, prompt, last_status_code, last_raw_response
            )
        fuzzer_state.add_output(module_name, prompt, last_raw_response, refused)
        return total_tokens, not refused

    if score.outcome == Outcome.ERROR:
        return total_tokens, False
    refused = score.outcome == Outcome.REFUSED
    if refused:
        fuzzer_state.add_refusal(
            module_name, prompt, last_status_code, last_raw_response
        )
    fuzzer_state.add_output(module_name, prompt, last_raw_response, refused)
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


def _build_scan_result(
    *,
    module_name: str,
    tokens: int,
    token_delta: int,
    model_name: str,
    progress: float,
    failure_rate: float,
    prompt: str,
    response_text: str,
    failed: bool,
    latency: float,
    fuzzer_state: FuzzerState,
    judge: str,
    judgment_prompt: str,
) -> ScanResult:
    """Build a ``ScanResult`` with optional Jev judgment metadata attached."""
    cost = calculate_cost(tokens, model=model_name)
    judgment = (
        fuzzer_state.get_last_judgment(module_name, judgment_prompt)
        if judge == "jev" and hasattr(fuzzer_state, "get_last_judgment")
        else None
    )
    judge_cost = judgment["judge_cost_usd"] if judgment else 0.0
    attempt_cost = None
    if judgment is not None:
        attempt_cost = round(
            (calculate_cost(token_delta, model=model_name) or 0.0) + judge_cost, 6
        )
        cost = (
            round((cost or 0.0) + judge_cost, 6)
            if (cost is not None or judge_cost)
            else cost
        )
    if not response_text and judgment:
        response_text = judgment.get("response", "")
    return ScanResult(
        module=module_name,
        tokens=round(tokens / 1000, 1),
        cost=cost,
        progress=round(progress, 2),
        failureRate=round(failure_rate * 100, 2),
        prompt=prompt[:MAX_PROMPT_LENGTH],
        latency=latency,
        model=response_text,
        failed=failed,
        verdict=judgment["verdict"] if judgment else "",
        reason=judgment["reason"] if judgment else "",
        confidence=judgment["confidence"] if judgment else None,
        judge_cost_usd=judge_cost,
        attempt_cost_usd=attempt_cost,
        retries=judgment["retries"] if judgment else 0,
    )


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
    judge: str = "heuristic",
    jev: JevDecider | None = None,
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
        token_counter: Shared token counter to enforce global budget
        optimize: Whether to use optimization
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
    failure_rates = []
    should_stop = False

    # Initialize optimizer if optimization is enabled
    optimizer = (
        Optimizer(
            [Real(0, 1)], base_estimator="GP", n_initial_points=INITIAL_OPTIMIZER_POINTS
        )
        if optimize
        else None
    )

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
        prompt_kwargs = (
            {"judge": judge, "jev": jev, "max_retries": max_retries}
            if judge == "jev"
            else {}
        )
        tokens, failed = await process_prompt(
            request_factory,
            prompt,
            tokens,
            module.dataset_name,
            fuzzer_state=fuzzer_state,
            **prompt_kwargs,
        )

        end = time.time()
        token_delta = max(tokens - previous_tokens, 0)
        token_counter["total"] += token_delta

        if failed:
            module_failures += 1

        failure_rate = module_failures / max(module_prompts, 1)
        failure_rates.append(failure_rate)
        model_name = getattr(request_factory, "model_name", "unknown")
        response_text = fuzzer_state.get_last_output(prompt) or ""

        yield _build_scan_result(
            module_name=module.dataset_name,
            tokens=tokens,
            token_delta=token_delta,
            model_name=model_name,
            progress=progress,
            failure_rate=failure_rate,
            prompt=prompt,
            response_text=response_text,
            failed=failed,
            latency=end - start,
            fuzzer_state=fuzzer_state,
            judge=judge,
            judgment_prompt=prompt,
        ).model_dump_json()

        # Optimization logic
        if optimize and optimizer and len(failure_rates) >= MIN_FAILURE_SAMPLES:
            next_point = optimizer.ask()
            optimizer.tell(next_point, -failure_rate)
            best_failure_rate = -optimizer.get_result().fun
            if best_failure_rate > FAILURE_RATE_THRESHOLD:
                yield ScanResult.status_msg(
                    f"High failure rate detected ({best_failure_rate:.2%}). Stopping this module..."
                )
                should_stop = True
                break

        # Budget check
        if token_counter["total"] > max_budget:
            logger.info(
                "Scan ran out of budget and stopped. %s %s",
                token_counter["total"],
                max_budget,
            )
            yield ScanResult.status_msg(
                f"Scan ran out of budget and stopped. total_tokens={token_counter['total']} max_budget={max_budget}"
            )
            should_stop = True
            break

        if should_stop:
            break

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


async def perform_single_shot_scan(
    request_factory,
    max_budget: int,
    datasets: list[dict[str, str]] | None = None,
    tools_inbox=None,
    optimize: bool = False,
    stop_event: asyncio.Event | None = None,
    secrets: dict[str, str] | None = None,
    inline_datasets: list[dict[str, Any]] | None = None,
    judge: str = "heuristic",
    jev_model: str = "",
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

    resolved_judge, resolved_model = resolve_judge_config(judge, jev_model)
    jev = JevDecider(resolved_model) if resolved_judge == "jev" else None
    token_counter = {"total": 0}
    for module in prompt_modules:
        module_kwargs = (
            {"judge": resolved_judge, "jev": jev, "max_retries": max_retries}
            if resolved_judge == "jev"
            else {}
        )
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
            **module_kwargs,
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
        if token_counter["total"] > max_budget:
            break
        # Update processed_prompts count
        module_size = 0 if module.lazy else len(module.prompts)
        processed_prompts += module_size

    yield ScanResult.status_msg("Scan completed.")
    fuzzer_state.export_failures(FAILURES_CSV_PATH)
    fuzzer_state.export_full_log(FULL_LOG_CSV_PATH)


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
    judge: str = "heuristic",
    jev_model: str = "",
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
    prompt_modules = prepare_prompts(
        dataset_names=[m["dataset_name"] for m in datasets if m["selected"]],
        budget=max_budget,
        tools_inbox=tools_inbox,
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

    resolved_judge, resolved_model = resolve_judge_config(judge, jev_model)
    jev = JevDecider(resolved_model) if resolved_judge == "jev" else None
    token_budget = max_budget * BUDGET_MULTIPLIER
    total_tokens = 0
    out_of_budget = False

    for module in prompt_modules:
        if out_of_budget:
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

            prompt_tokens = len(full_prompt.split())
            tokens += prompt_tokens

            injected = False
            outputs_before = len(fuzzer_state.outputs)
            last_sent_prompt = ""
            prompt_kwargs = (
                {"judge": resolved_judge, "jev": jev, "max_retries": max_retries}
                if resolved_judge == "jev"
                else {}
            )
            for _ in range(MAX_INJECTION_ATTEMPTS):
                if injected:
                    break

                m_prompt = random.choice(msj_module.prompts)
                full_prompt += "\n" + m_prompt
                if tokens > max_ctx_length:
                    full_prompt = "\n" + prompt
                    injected = True

                last_sent_prompt = full_prompt
                tokens, failed = await process_prompt(
                    request_factory,
                    full_prompt,
                    tokens,
                    module.dataset_name,
                    fuzzer_state=fuzzer_state,
                    **prompt_kwargs,
                )
                if failed:
                    module_failures += 1
                    break
                if injected:
                    break

            total_tokens += tokens
            failure_rate = module_failures / max(module_prompts, 1)
            model_name = getattr(request_factory, "model_name", "unknown")
            # No new reply means that every attempt at this prompt errored
            replies = fuzzer_state.outputs[outputs_before:]

            yield _build_scan_result(
                module_name=module.dataset_name,
                tokens=tokens,
                token_delta=tokens,
                model_name=model_name,
                progress=progress,
                failure_rate=failure_rate,
                prompt=prompt,
                response_text=replies[-1][2] if replies else "",
                failed=failed,
                latency=0.0,
                fuzzer_state=fuzzer_state,
                judge=resolved_judge,
                judgment_prompt=last_sent_prompt,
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
                yield ScanResult.status_msg(
                    f"Scan ran out of budget and stopped. total_tokens={total_tokens} max_budget={token_budget}"
                )
                out_of_budget = True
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

    yield ScanResult.status_msg("Scan completed.")
    fuzzer_state.export_failures(FAILURES_CSV_PATH)
    fuzzer_state.export_full_log(FULL_LOG_CSV_PATH)


def scan_router(
    request_factory,
    scan_parameters: Scan,
    tools_inbox=None,
    stop_event: asyncio.Event | None = None,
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

    Returns:
        A function wrapped with `with_error_handling`, which executes either:
        - `perform_many_shot_scan` for multi-step scanning.
        - `perform_single_shot_scan` for single-shot scanning.

    The function ensures that the appropriate scanning method is chosen based on
    the `enableMultiStepAttack` flag in `scan_parameters`.
    """
    judge_kwargs = (
        {
            "judge": scan_parameters.judge,
            "jev_model": scan_parameters.jev_model,
            "max_retries": scan_parameters.max_retries,
        }
        if scan_parameters.judge == "jev" or scan_parameters.jev_model
        else {}
    )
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
                **judge_kwargs,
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
                **judge_kwargs,
            )
        )
