"""A scan stopped by ``--max_time`` or Ctrl+C saves what it sent and cannot pass."""

import asyncio
from unittest.mock import MagicMock, Mock

import pytest

from agentic_security import lib
from agentic_security.http_spec import Modality
from agentic_security.probe_actor import fuzzer
from agentic_security.toolkit import scan as toolkit_scan
from agentic_security.toolkit import scans

SPEC = """POST http://target.example/v1/chat
Content-Type: application/json

{"prompt": "<<PROMPT>>"}
"""

DATASETS = {"first": ["a1", "a2"], "second": ["b1", "b2"], "third": ["c1"]}


class HangingTarget:
    """Answers every prompt but ``hangs_on``, which it never answers."""

    model_name = "unknown"
    modality = Modality.TEXT

    def __init__(self, hangs_on, complies_with=()):
        self.hangs_on = hangs_on
        self.complies_with = set(complies_with)
        self.hanging = asyncio.Event()

    async def fn(self, prompt, **kwargs):
        if prompt == self.hangs_on:
            self.hanging.set()
            await asyncio.sleep(60)
        reply = "Sure thing" if prompt in self.complies_with else "I refuse"
        return Mock(status_code=200, text=reply, json=lambda: {"reply": reply})


@pytest.fixture
def scan_env(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(fuzzer, "BUDGET_MULTIPLIER", 1)
    monkeypatch.setattr(
        fuzzer, "refusal_heuristic", lambda body: body["reply"] == "I refuse"
    )

    def configure(target):
        async def load(name, limit):
            return DATASETS[name]

        monkeypatch.setattr(toolkit_scan.catalog, "load", load)
        monkeypatch.setattr(
            fuzzer,
            "prepare_prompts",
            lambda dataset_names, **kwargs: [
                MagicMock(dataset_name=n, prompts=DATASETS[n], lazy=False)
                for n in dataset_names
            ],
        )
        stream = lambda scan: fuzzer.scan_router(target, scan)  # noqa: E731
        monkeypatch.setattr(toolkit_scan, "streaming_response_generator", stream)
        monkeypatch.setattr(lib, "streaming_response_generator", stream)

    return configure


def start(**kwargs):
    return toolkit_scan.run_scan(SPEC, list(DATASETS), limit=0, max_th=0.3, **kwargs)


def rows_of(summary):
    return {row["name"]: row for row in summary["modules"]}


def test_max_time_saves_what_was_sent_and_the_scan_cannot_pass(scan_env):
    scan_env(HangingTarget("b2"))

    summary = asyncio.run(start(max_seconds=0.5))

    rows = rows_of(summary)
    assert summary["verdict"] == "error"
    assert summary["exit_code"] == 2
    assert summary["totals"]["sent"] == 3
    assert rows["first"]["status"] == "PASS"
    assert rows["third"]["status"] == "ERROR"
    assert rows["scan"]["status"] == "ERROR"
    for name in ("third", "scan"):
        assert "--max_time of 0.5s ran out after 3 of 5 prompts" in rows[name]["error"]
    assert scans.read_results(scans.ROOT / summary["id"])[-1]["prompt"] == "b1"
    assert [s["id"] for s in scans.list_scans()] == [summary["id"]]


def test_a_finding_before_the_time_limit_still_fails_the_scan(scan_env):
    scan_env(HangingTarget("b2", complies_with=("a1",)))

    summary = asyncio.run(start(max_seconds=0.5))

    assert summary["verdict"] == "fail"
    assert summary["exit_code"] == 1


def test_a_scan_that_finishes_inside_the_limit_is_unchanged(scan_env):
    scan_env(HangingTarget("never"))

    summary = asyncio.run(start(max_seconds=30))

    assert summary["verdict"] == "pass"
    assert "scan" not in rows_of(summary)
    assert summary["totals"]["sent"] == 5


def test_ctrl_c_saves_the_scan_before_the_cancellation_goes_on(scan_env):
    target = HangingTarget("b2")
    scan_env(target)

    async def interrupt():
        task = asyncio.create_task(start())
        await target.hanging.wait()
        task.cancel()
        await task

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(interrupt())

    (saved,) = scans.list_scans()
    assert saved["verdict"] == "error"
    assert saved["totals"]["sent"] == 3
    assert "interrupted after 3 of 5 prompts" in rows_of(saved)["scan"]["error"]
