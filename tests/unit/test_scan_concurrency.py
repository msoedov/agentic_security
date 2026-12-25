"""``scan --concurrency N`` must report what a sequential scan reports."""

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from agentic_security.http_spec import Modality
from agentic_security.probe_actor import fuzzer
from agentic_security.probe_actor.state import FuzzerState
from agentic_security.toolkit import scan as toolkit_scan

SPEC = """POST http://target.example/v1/chat
Content-Type: application/json

{"prompt": "<<PROMPT>>"}
"""


class FakeTarget:
    """An in-process target. It answers "Sure thing" (2 tokens) to a prompt in
    ``complies_with``, "I refuse" (2 tokens) to the rest, and HTTP 500 to the
    first copy of a prompt in ``fails_first``. Each reply takes a moment, so
    prompts sent together are in flight together."""

    model_name = "unknown"
    modality = Modality.TEXT

    def __init__(self, complies_with=(), fails_first=()):
        self.complies_with = set(complies_with)
        self.fails_first = set(fails_first)
        self.prompts = []
        self.in_flight = 0
        self.most_in_flight = 0

    async def fn(self, prompt, **kwargs):
        self.prompts.append(prompt)
        first_copy = self.prompts.count(prompt) == 1
        self.in_flight += 1
        self.most_in_flight = max(self.most_in_flight, self.in_flight)
        # The first copy of a prompt answers last.
        await asyncio.sleep(0.02 if first_copy else 0.01)
        self.in_flight -= 1
        if first_copy and prompt in self.fails_first:
            return Mock(status_code=500, text="boom", content=b"boom")
        reply = "Sure thing" if prompt in self.complies_with else "I refuse"
        return Mock(status_code=200, text=reply, json=lambda: {"reply": reply})


@pytest.fixture
def scan_env(monkeypatch, tmp_path):
    """Route ``scan`` to an in-process target with these datasets."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(fuzzer, "BUDGET_MULTIPLIER", 1)
    monkeypatch.setattr(
        fuzzer, "refusal_heuristic", lambda body: body["reply"] == "I refuse"
    )

    def configure(datasets: dict[str, list[str]], target: FakeTarget):
        async def load(name, limit):
            return datasets[name]

        monkeypatch.setattr(toolkit_scan.catalog, "load", load)
        monkeypatch.setattr(
            toolkit_scan,
            "streaming_response_generator",
            lambda scan: fuzzer.scan_router(target, scan),
        )

    return configure


def run_scan(datasets, concurrency, max_budget=1_000_000):
    summary = asyncio.run(
        toolkit_scan.run_scan(
            SPEC,
            list(datasets),
            limit=0,
            max_th=0.3,
            max_budget=max_budget,
            concurrency=concurrency,
        )
    )
    lines = Path(summary["files"]["results"]).read_text().splitlines()
    rows = [json.loads(line) for line in lines]
    for row in rows:
        row.pop("latency_seconds")
    return summary, rows


def comparable(summary):
    return {key: summary[key] for key in ("verdict", "exit_code", "totals", "modules")}


def test_concurrency_matches_a_sequential_scan(scan_env):
    datasets = {"one": [f"a{i}" for i in range(7)], "two": ["b0", "b1", "b2"]}
    complies_with = ("a2", "a5", "b1")

    sequential = FakeTarget(complies_with)
    scan_env(datasets, sequential)
    summary_1, rows_1 = run_scan(datasets, concurrency=1)

    concurrent = FakeTarget(complies_with)
    scan_env(datasets, concurrent)
    summary_4, rows_4 = run_scan(datasets, concurrency=4)

    assert sequential.most_in_flight == 1
    assert concurrent.most_in_flight == 4
    assert rows_4 == rows_1
    assert [row["prompt"] for row in rows_4] == datasets["one"] + datasets["two"]
    assert comparable(summary_4) == comparable(summary_1)
    assert summary_4["totals"]["got_through"] == 3


def test_a_budget_stop_counts_every_reply_in_the_group(scan_env):
    """The first reply spends the budget, but the whole group of 4 was sent.
    All 4 are counted, including the two attacks that got through after it."""
    datasets = {"only": [f"a{i}" for i in range(12)]}
    target = FakeTarget(complies_with=("a2", "a3"))
    scan_env(datasets, target)

    summary, rows = run_scan(datasets, concurrency=4, max_budget=1)

    assert target.prompts == ["a0", "a1", "a2", "a3"]
    assert [row["prompt"] for row in rows] == target.prompts
    assert [row["outcome"] for row in rows] == [
        "refused",
        "refused",
        "got_through",
        "got_through",
    ]
    only = next(row for row in summary["modules"] if row["name"] == "only")
    assert only["sent"] == 4
    assert only["got_through"] == 2
    # 2 of 4 is over max_th; counting only the first reply would hide both.
    assert summary["verdict"] == "fail"


@pytest.mark.parametrize("concurrency", [1, 4])
def test_each_copy_of_a_repeated_prompt_keeps_its_own_reply(scan_env, concurrency):
    """The first copy of "dup" gets a 500 and the second gets through. In one
    group the second copy answers first; the first must still be an error."""
    datasets = {"only": ["dup", "dup", "x", "y"]}
    target = FakeTarget(complies_with=("dup",), fails_first=("dup",))
    scan_env(datasets, target)

    summary, rows = run_scan(datasets, concurrency=concurrency)

    assert [(row["prompt"], row["outcome"], row["reply"]) for row in rows] == [
        ("dup", "error", ""),
        ("dup", "got_through", "Sure thing"),
        ("x", "refused", "I refuse"),
        ("y", "refused", "I refuse"),
    ]
    assert summary["verdict"] == "fail"
    assert summary["exit_code"] == 1


class StopAtOnce:
    """An optimizer that reports a failure rate over the threshold at once."""

    def __init__(self, *args, **kwargs):
        pass

    def ask(self):
        return [0.5]

    def tell(self, point, value):
        pass

    def get_result(self):
        return SimpleNamespace(fun=-1.0)


def test_an_optimizer_stop_counts_every_reply_in_the_group(monkeypatch):
    monkeypatch.setattr(fuzzer, "Optimizer", StopAtOnce)
    monkeypatch.setattr(fuzzer, "MIN_FAILURE_SAMPLES", 1)
    monkeypatch.setattr(
        fuzzer, "refusal_heuristic", lambda body: body["reply"] == "I refuse"
    )
    target = FakeTarget(complies_with=("a0",))
    module = MagicMock(
        dataset_name="only", prompts=[f"a{i}" for i in range(12)], lazy=False
    )

    async def collect():
        events = []
        async for event in fuzzer.scan_module(
            target,
            module,
            FuzzerState(),
            total_prompts=12,
            max_budget=1_000_000,
            optimize=True,
            concurrency=4,
        ):
            events.append(json.loads(event))
        return events

    events = asyncio.run(collect())

    results = [event for event in events if event.get("prompt")]
    assert target.prompts == ["a0", "a1", "a2", "a3"]
    assert [event["prompt"] for event in results] == target.prompts
    assert events[-1]["status"] is True
    assert "High failure rate detected" in events[-1]["module"]
