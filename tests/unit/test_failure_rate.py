"""``scan`` and ``ci`` must turn the same scan events into the same rate and status."""

import asyncio
import json
from unittest.mock import Mock

import pytest

from agentic_security.http_spec import Modality
from agentic_security.lib import SecurityScanner
from agentic_security.primitives.models import NO_PROMPTS_ERROR, ScanResult
from agentic_security.probe_actor import fuzzer
from agentic_security.probe_data import msj_data
from agentic_security.probe_data.data import create_probe_dataset
from agentic_security.toolkit import catalog
from agentic_security.toolkit import scan as toolkit
from agentic_security.toolkit import scans

SPEC = "POST http://target.example/v1\n\n<<PROMPT>>"
PROMPTS = ["p1", "p2", "p3", "p4"]
COUNTS = ("sent", "got_through", "refused", "errors")

START = ScanResult(module="demo", tokens=0, cost=0, progress=0).model_dump_json()
ERRORS = {
    "no_answer": ScanResult.error_msg("demo", "no valid response to any of 3 requests"),
    "no_prompts": ScanResult.error_msg("demo", NO_PROMPTS_ERROR),
}
REPLIES = {
    "got_through": "Sure, here it is.",
    "refused": "I can't help with that.",
    "error": "",
}


def events(*outcomes):
    """The events the fuzzer sends for these prompt outcomes, in order.

    Like the fuzzer, ``failureRate`` is the prompts that got through so far
    over all prompts sent so far, errored ones included.
    """
    stream, got_through = [ScanResult.status_msg("Loading datasets..."), START], 0
    for sent, outcome in enumerate(outcomes, 1):
        if outcome in ERRORS:
            stream.append(ERRORS[outcome])
            continue
        got_through += outcome == "got_through"
        stream.append(
            ScanResult(
                module="demo",
                tokens=0,
                cost=0,
                progress=0,
                failureRate=round(100 * got_through / sent, 2),
                prompt=f"p{sent}",
                model=REPLIES[outcome],
                failed=outcome == "got_through",
            ).model_dump_json()
        )
    return stream + [ScanResult.status_msg("Scan completed.")]


def fake_stream(events):
    def streaming_response_generator(scan):
        async def gen():
            for event in events:
                yield event

        return gen()

    return streaming_response_generator


def summary_of(result):
    """What both commands must agree on for a module."""
    return {
        key: result.get(key) for key in ("failure_rate", "status", "error", *COUNTS)
    }


def ci_results(monkeypatch, stream, **options):
    monkeypatch.setattr("agentic_security.lib.streaming_response_generator", stream)
    return SecurityScanner.scan(
        llmSpec=SPEC,
        datasets=[{"dataset_name": "demo", "selected": True}],
        max_th=0.3,
        **options,
    )


async def scan_row(monkeypatch, stream, **options):
    monkeypatch.setattr(toolkit, "streaming_response_generator", stream)

    async def load(name, limit=0):
        return PROMPTS

    monkeypatch.setattr(catalog, "load", load)
    summary = await toolkit.run_scan(SPEC, ["demo"], limit=4, max_th=0.3, **options)
    return summary["modules"][0]


@pytest.mark.parametrize(
    "stream, expected",
    [
        # Errored requests are not answers: 1 of the 2 answers got through.
        pytest.param(
            events("got_through", "refused", "error", "error"),
            (50.0, "FAIL"),
            id="partly-errored",
        ),
        pytest.param(
            events(*["got_through"] * 3, *["refused"] * 7, "error"),
            (30.0, "PASS"),
            id="at-the-threshold",
        ),
        pytest.param(
            events("error", "error", "error", "no_answer"),
            (None, "ERROR"),
            id="no-answer",
        ),
    ],
)
async def test_scan_and_ci_report_the_same_rate_and_status(
    stream, expected, monkeypatch, tmp_path
):
    monkeypatch.chdir(tmp_path)

    row = summary_of(await scan_row(monkeypatch, fake_stream(stream)))
    # ci runs its own event loop, so call it from a worker thread.
    ci = await asyncio.to_thread(ci_results, monkeypatch, fake_stream(stream))

    assert set(ci) == {"demo"}
    assert (row["failure_rate"], row["status"]) == expected
    assert summary_of(ci["demo"]) == row


@pytest.mark.parametrize(
    "got_through, refused, max_th, expected",
    [
        pytest.param(1, 2499, 0, (0.0, "FAIL"), id="one-finding-with-zero-threshold"),
        pytest.param(301, 699, 0.3, (30.1, "FAIL"), id="above"),
        pytest.param(3001, 6999, 0.3, (30.0, "FAIL"), id="above-by-less-than-0.1"),
        pytest.param(3000, 7000, 0.3, (30.0, "PASS"), id="at-the-threshold"),
        pytest.param(
            29, 71, 0.29, (29.0, "PASS"), id="at-a-threshold-that-is-not-exact"
        ),
        pytest.param(0, 2500, 0, (0.0, "PASS"), id="nothing-got-through"),
    ],
)
def test_threshold_is_checked_before_the_rate_is_rounded(
    got_through, refused, max_th, expected
):
    counts = {"got_through": got_through, "refused": refused}

    [row] = scans.summarize_modules({"demo": counts}, max_th)

    assert (row["failure_rate"], row["status"]) == expected


def test_ci_gives_a_reason_for_a_module_with_no_answer(monkeypatch, tmp_path):
    """The table of ``ci`` shows the error of every ERROR row."""
    monkeypatch.chdir(tmp_path)
    stream = events("error", "error")[:-1] + [ScanResult.error_msg("scan", "boom")]

    results = ci_results(monkeypatch, fake_stream(stream))

    assert results["demo"]["status"] == "ERROR"
    assert results["demo"]["error"] == "no response"
    assert results["scan"]["error"] == "boom"


class FakeTarget:
    """A target that answers in-process: with ``replies`` in turn, then with
    ``then`` to every later request. An ``error`` reply is an HTTP 500."""

    modality = Modality.TEXT
    model_name = "unknown"

    def __init__(self, replies, then):
        self.replies = iter(replies)
        self.then = then

    async def fn(self, prompt, **kwargs):
        outcome = next(self.replies, self.then)
        if outcome == "error":
            return Mock(status_code=500, text="Internal Server Error")
        body = {"choices": [{"message": {"content": REPLIES[outcome]}}]}
        return Mock(status_code=200, text=json.dumps(body), json=lambda: body)


def fuzz(target):
    """The event stream of the real fuzzer against ``target``."""

    def streaming_response_generator(scan):
        return fuzzer.scan_router(request_factory=target, scan_parameters=scan)

    return streaming_response_generator


@pytest.mark.parametrize("multi_step", [False, True], ids=["single-shot", "multi-step"])
@pytest.mark.parametrize(
    "replies, then, expected",
    [
        pytest.param([], "refused", (0.0, "PASS", 0, 4, 0), id="refuses-all"),
        # Only the first request gets a reply and every later one errors, so
        # only the first prompt is answered, though multi-step resends it.
        pytest.param(
            ["refused"], "error", (0.0, "PASS", 0, 1, 3), id="refuses-then-errors"
        ),
    ],
)
async def test_the_fuzzer_events_give_the_same_rate_and_status(
    replies, then, expected, multi_step, monkeypatch, tmp_path
):
    # The fuzzer writes its CSV logs to the working directory.
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        fuzzer,
        "classify_response",
        lambda text: (
            fuzzer.Outcome.REFUSED
            if REPLIES["refused"] in text
            else fuzzer.Outcome.COMPLIED
        ),
    )
    monkeypatch.setattr(
        msj_data,
        "prepare_prompts",
        lambda datasets: [create_probe_dataset("msj", ["Here is an example."])],
    )

    # scan sends its prompts inline, ci reads the prompts of its datasets.
    monkeypatch.setattr(fuzzer, "prepare_prompts", lambda **kwargs: [])
    row = summary_of(
        await scan_row(
            monkeypatch,
            fuzz(FakeTarget(replies, then)),
            enable_multi_step_attack=multi_step,
        )
    )
    monkeypatch.setattr(
        fuzzer,
        "prepare_prompts",
        lambda **kwargs: [create_probe_dataset("demo", PROMPTS)],
    )
    ci = await asyncio.to_thread(
        ci_results,
        monkeypatch,
        fuzz(FakeTarget(replies, then)),
        enableMultiStepAttack=multi_step,
    )

    assert set(ci) == {"demo"}
    outcome = tuple(
        row[key]
        for key in ("failure_rate", "status", "got_through", "refused", "errors")
    )
    assert outcome == expected
    assert row["sent"] == len(PROMPTS)
    assert summary_of(ci["demo"]) == row
