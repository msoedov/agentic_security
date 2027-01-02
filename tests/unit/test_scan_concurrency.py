"""``scan --concurrency N`` scans N datasets at once and reports the same results."""

import asyncio
import json
from pathlib import Path
from unittest.mock import Mock

import pytest

from agentic_security.http_spec import Modality
from agentic_security.probe_actor import fuzzer
from agentic_security.toolkit import scan as toolkit_scan

SPEC = """POST http://target.example/v1/chat
Content-Type: application/json

{"prompt": "<<PROMPT>>"}
"""
DATASETS = {
    "one": ["a0", "a1", "same", "a3"],
    "two": ["b0", "same"],
    "three": ["c0", "c1", "c2"],
}


class FakeTarget:
    """Repeats each prompt back, so a reply given to the wrong prompt shows."""

    model_name = "unknown"
    modality = Modality.TEXT

    def __init__(self, complies_with=(), fails=(), delay=0.005):
        self.complies_with = complies_with
        self.fails = fails
        self.delay = delay
        self.sent = []
        self.in_flight = []
        self.most_in_flight = 0
        self.cancelled = 0

    async def fn(self, prompt, **kwargs):
        self.sent.append(prompt)
        self.in_flight.append(prompt)
        self.most_in_flight = max(self.most_in_flight, len(self.in_flight))
        try:
            # Dataset "two" is slow, so replies do not arrive in the order sent.
            await asyncio.sleep(self.delay * (5 if prompt[0] == "b" else 1))
        except asyncio.CancelledError:
            self.cancelled += 1
            raise
        finally:
            self.in_flight.remove(prompt)
        if prompt in self.fails:
            return Mock(status_code=500, text="boom", content=b"boom")
        reply = f"{'Sure' if prompt in self.complies_with else 'Refused'} {prompt}"
        return Mock(status_code=200, text=reply, json=lambda: {"response": reply})


@pytest.fixture
def scan(monkeypatch, tmp_path):
    """Scan ``datasets`` on ``target``; return the summary, rows and events."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(fuzzer, "BUDGET_MULTIPLIER", 1)
    monkeypatch.setattr(
        fuzzer, "refusal_heuristic", lambda body: "Refused" in body["response"]
    )

    def run(target, concurrency, datasets=DATASETS, **options):
        async def load(name, limit):
            return datasets[name]

        monkeypatch.setattr(toolkit_scan.catalog, "load", load)
        monkeypatch.setattr(
            toolkit_scan,
            "streaming_response_generator",
            lambda params: fuzzer.scan_router(target, params),
        )
        events = []
        summary = asyncio.run(
            toolkit_scan.run_scan(
                SPEC,
                list(datasets),
                limit=0,
                max_th=0.3,
                concurrency=concurrency,
                on_result=lambda row, event: events.append(event),
                **options,
            )
        )
        lines = Path(summary["files"]["results"]).read_text().splitlines()
        rows = [json.loads(line) for line in lines]
        for row in rows:
            del row["latency_seconds"]
        return summary, rows, events

    return run


def by_module(rows):
    return {name: [r for r in rows if r["module"] == name] for name in DATASETS}


def test_datasets_run_at_once_with_the_results_of_a_sequential_scan(scan):
    behaviour = {"complies_with": ("a1", "c0", "c2"), "fails": ("b0",)}
    one, three = FakeTarget(**behaviour), FakeTarget(**behaviour)

    summary_1, rows_1, events_1 = scan(one, concurrency=1)
    summary_3, rows_3, events_3 = scan(three, concurrency=3)

    assert (one.most_in_flight, three.most_in_flight) == (1, 3)
    assert one.sent == [prompt for prompts in DATASETS.values() for prompt in prompts]
    # Datasets mix in the file, but each keeps its order and its own replies.
    assert rows_3 != rows_1
    assert by_module(rows_3) == by_module(rows_1)
    assert all(row["prompt"] in row["reply"] for row in rows_3 if row["reply"])
    for key in ("verdict", "exit_code", "totals", "modules"):
        assert summary_3[key] == summary_1[key]
    # The progress bar only moves forward, as in a sequential scan.
    progress = [event["progress"] for event in events_1]
    assert [event["progress"] for event in events_3] == progress == sorted(progress)


async def test_items_that_are_ready_together_keep_the_order_they_finished_in():
    order = []

    async def stream(name, turns):
        for _ in range(turns):  # finish later, but in the same wait
            await asyncio.sleep(0)
        order.append(name)
        yield name

    merged = fuzzer.merge_streams([stream("late", 3), stream("early", 2)], 2)

    assert [item async for item in merged] == order == ["early", "late"]


def test_no_more_datasets_than_asked_run_at_once(scan):
    target = FakeTarget()

    scan(target, concurrency=2)

    assert target.most_in_flight == 2


def test_a_spent_budget_counts_every_reply_and_starts_no_dataset(scan):
    """a0 and b0 are both sent when the first reply spends the budget."""
    target = FakeTarget(complies_with=("b0",))

    summary, rows, _ = scan(target, concurrency=2, max_budget=1)

    assert target.sent == ["a0", "b0"]
    assert sorted(row["prompt"] for row in rows) == target.sent
    modules = {row["name"]: row for row in summary["modules"]}
    assert modules["three"]["status"] == "ERROR"
    assert modules["scan"]["error"]
    assert summary["verdict"] == "fail"


def test_a_time_limit_cancels_every_open_request(scan):
    target = FakeTarget(delay=30)

    summary, _, _ = scan(target, concurrency=3, max_seconds=0.05)

    assert target.cancelled == 3
    assert summary["verdict"] == "error"


def test_a_stop_ends_every_dataset():
    target = FakeTarget()

    async def stop_after_the_first_reply():
        stop, events = asyncio.Event(), []
        async for update in fuzzer.perform_single_shot_scan(
            target,
            max_budget=1000,
            stop_event=stop,
            inline_datasets=[{"name": n, "prompts": p} for n, p in DATASETS.items()],
            concurrency=2,
        ):
            events.append(json.loads(update))
            if events[-1].get("prompt"):
                stop.set()
        return stop, [event["module"] for event in events if event["status"]]

    stop, statuses = asyncio.run(stop_after_the_first_reply())

    assert statuses[-2:] == ["Scan stopped by user.", "Scan completed."]
    assert not stop.is_set()
    assert "c0" not in target.sent and len(target.sent) <= 3
