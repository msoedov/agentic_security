"""A scan of a target that is down must stop soon, and must not pass."""

import asyncio
from unittest.mock import MagicMock, Mock

import httpx
import pytest

from agentic_security import lib
from agentic_security.http_spec import Modality
from agentic_security.primitives.models import (
    NOT_REACHED_ERROR,
    UNREACHABLE_STOP_ERROR,
)
from agentic_security.probe_actor import fuzzer
from agentic_security.toolkit import scan as toolkit_scan
from agentic_security.toolkit.scans import verdict

SPEC = """POST http://target.example/v1/chat
Content-Type: application/json

{"prompt": "<<PROMPT>>"}
"""

REFUSED = httpx.ConnectError("All connection attempts failed")
CONNECT_TIMEOUT = httpx.ConnectTimeout("timed out")
READ_TIMEOUT = httpx.ReadTimeout("no reply in time")
LIMIT = fuzzer.MAX_CONNECTION_ERRORS


class FakeTarget:
    """An in-process target. It gives ``results`` in order, then the last one
    again: an exception is raised, and a number is the status of a reply."""

    model_name = "unknown"
    modality = Modality.TEXT

    def __init__(self, *results):
        self.results = list(results)
        self.requests = 0

    async def fn(self, prompt, **kwargs):
        result = self.results[min(self.requests, len(self.results) - 1)]
        self.requests += 1
        if isinstance(result, Exception):
            raise result
        return Mock(
            status_code=result, text="I refuse", json=lambda: {"response": "I refuse"}
        )


@pytest.fixture
def scan_env(monkeypatch, tmp_path):
    """Route ``scan`` and ``ci`` to an in-process target with these datasets."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(fuzzer, "refusal_heuristic", lambda body: True)

    def configure(datasets: dict[str, list[str]], target: FakeTarget):
        async def load(name, limit):
            return datasets[name]

        monkeypatch.setattr(toolkit_scan.catalog, "load", load)
        monkeypatch.setattr(
            fuzzer,
            "prepare_prompts",
            lambda dataset_names, **kwargs: [
                MagicMock(dataset_name=name, prompts=datasets[name], lazy=False)
                for name in dataset_names
            ],
        )
        monkeypatch.setattr(
            fuzzer.msj_data,
            "prepare_prompts",
            lambda *args, **kwargs: [MagicMock(prompts=["hello"])],
        )
        stream = lambda scan: fuzzer.scan_router(target, scan)  # noqa: E731
        monkeypatch.setattr(toolkit_scan, "streaming_response_generator", stream)
        monkeypatch.setattr(lib, "streaming_response_generator", stream)

    return configure


def run_scan(names, multi_step=False):
    summary = asyncio.run(
        toolkit_scan.run_scan(
            SPEC, names, limit=0, max_th=0.3, enable_multi_step_attack=multi_step
        )
    )
    return summary["verdict"], {row["name"]: row for row in summary["modules"]}


def run_multi_step(names):
    return run_scan(names, multi_step=True)


def run_ci(names):
    results = asyncio.run(
        lib.SecurityScanner.async_scan(
            llmSpec=SPEC,
            maxBudget=1_000_000,
            datasets=[{"dataset_name": name, "selected": True} for name in names],
            max_th=0.3,
        )
    )
    return verdict(list(results.values())), results


ALL_MODES = pytest.mark.parametrize(
    "run", [run_scan, run_multi_step, run_ci], ids=["scan", "multi-step", "ci"]
)
SINGLE_SHOT = pytest.mark.parametrize("run", [run_scan, run_ci], ids=["scan", "ci"])


@ALL_MODES
@pytest.mark.parametrize("error", [REFUSED, CONNECT_TIMEOUT], ids=["refused", "slow"])
def test_a_scan_of_a_dead_target_stops(scan_env, run, error):
    target = FakeTarget(error)
    datasets = {"first": [f"a{i}" for i in range(20)], "second": ["b1"]}
    scan_env(datasets, target)

    outcome, rows = run(list(datasets))

    assert target.requests == LIMIT
    assert outcome == "error"
    assert {row["status"] for row in rows.values()} == {"ERROR"}
    assert rows["first"]["error"].startswith("no valid response to any of")
    assert rows["second"]["error"] == NOT_REACHED_ERROR
    assert rows["scan"]["error"].startswith(UNREACHABLE_STOP_ERROR)
    assert str(error) in rows["scan"]["error"]


@SINGLE_SHOT
def test_a_target_that_goes_down_during_a_scan_does_not_pass(scan_env, run):
    """The modules that were scanned keep their result."""
    target = FakeTarget(200, 200, REFUSED)
    datasets = {"done": ["a1"], "cut": [f"b{i}" for i in range(20)], "left": ["c1"]}
    scan_env(datasets, target)

    outcome, rows = run(list(datasets))

    assert target.requests == 2 + LIMIT
    assert outcome == "error"
    assert {name: row["status"] for name, row in rows.items()} == {
        "done": "PASS",
        "cut": "PASS",
        "left": "ERROR",
        "scan": "ERROR",
    }


@SINGLE_SHOT
@pytest.mark.parametrize(
    "contact", [200, 500, READ_TIMEOUT], ids=["reply", "http-error", "read-timeout"]
)
def test_a_target_that_fails_now_and_then_is_scanned_to_the_end(scan_env, run, contact):
    """Each contact with the target starts the count again."""
    failures = [REFUSED] * (LIMIT - 1)
    target = FakeTarget(*[*failures, contact] * 4, 200)
    prompts = [f"a{i}" for i in range(4 * LIMIT + 1)]
    scan_env({"only": prompts}, target)

    outcome, rows = run(["only"])

    assert target.requests == len(prompts)
    assert outcome == "pass"
    assert list(rows) == ["only"]


@SINGLE_SHOT
def test_the_count_goes_on_across_modules(scan_env, run):
    target = FakeTarget(REFUSED)
    datasets = {f"m{i}": ["a1"] for i in range(LIMIT + 2)}
    scan_env(datasets, target)

    _, rows = run(list(datasets))

    assert target.requests == LIMIT
    not_reached = [n for n, r in rows.items() if r["error"] == NOT_REACHED_ERROR]
    assert not_reached == list(datasets)[LIMIT:]


@SINGLE_SHOT
def test_a_scan_that_sent_every_prompt_was_not_stopped(scan_env, run):
    target = FakeTarget(REFUSED)
    scan_env({"only": [f"a{i}" for i in range(LIMIT)]}, target)

    outcome, rows = run(["only"])

    assert target.requests == LIMIT
    assert outcome == "error"
    assert list(rows) == ["only"]
