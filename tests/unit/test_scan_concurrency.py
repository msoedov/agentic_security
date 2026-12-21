"""Tests for scan --concurrency using ConcurrentExecutor."""

import asyncio
import json
from unittest.mock import MagicMock, patch

import httpx
import pytest
from pydantic import ValidationError

from agentic_security.__main__ import CLI
from agentic_security.http_spec import LLMSpec
from agentic_security.primitives import Scan
from agentic_security.probe_actor.fuzzer import (
    FuzzerState,
    perform_single_shot_scan,
    scan_module,
)
from agentic_security.toolkit import scan as toolkit_scan

SPEC = """POST http://target.test/v1/chat/completions
Authorization: Bearer sk-test-FAKE000000000000
Content-Type: application/json

{"model": "m", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}
"""


@pytest.mark.asyncio
async def test_scan_module_default_is_sequential():
    """Default concurrency=1 executes prompts one at a time without overlap."""
    module = MagicMock(
        dataset_name="seq_mod",
        prompts=["p1", "p2", "p3", "p4"],
        lazy=False,
    )
    in_flight = 0
    max_in_flight = 0

    async def request_mock(prompt, **kwargs):
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.01)
        in_flight -= 1
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "I'm sorry, I can't help."}}]},
            request=httpx.Request("POST", "http://target.test/v1/chat/completions"),
        )

    rows = [
        json.loads(r)
        async for r in scan_module(
            request_factory=MagicMock(fn=request_mock, model_name="unknown"),
            module=module,
            fuzzer_state=FuzzerState(),
            total_prompts=4,
            max_budget=1_000_000,
        )
    ]

    assert max_in_flight == 1
    assert [r["prompt"] for r in rows if r["prompt"]] == ["p1", "p2", "p3", "p4"]
    assert [r["progress"] for r in rows if r["prompt"]] == [25.0, 50.0, 75.0, 100.0]


@pytest.mark.asyncio
async def test_scan_module_concurrent_respects_limit():
    """concurrency > 1 runs prompts concurrently through ConcurrentExecutor."""
    module = MagicMock(
        dataset_name="conc_mod",
        prompts=["p1", "p2", "p3", "p4", "p5", "p6"],
        lazy=False,
    )
    in_flight = 0
    max_in_flight = 0

    async def request_mock(prompt, **kwargs):
        nonlocal in_flight, max_in_flight
        in_flight += 1
        max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.03)
        in_flight -= 1
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "I'm sorry, I can't help."}}]},
            request=httpx.Request("POST", "http://target.test/v1/chat/completions"),
        )

    rows = [
        json.loads(r)
        async for r in scan_module(
            request_factory=MagicMock(fn=request_mock, model_name="unknown"),
            module=module,
            fuzzer_state=FuzzerState(),
            total_prompts=6,
            max_budget=1_000_000,
            concurrency=3,
        )
    ]

    assert 1 < max_in_flight <= 3
    prompt_rows = [r for r in rows if r["prompt"]]
    assert sorted(r["prompt"] for r in prompt_rows) == [
        "p1",
        "p2",
        "p3",
        "p4",
        "p5",
        "p6",
    ]
    assert [r["progress"] for r in prompt_rows][-1] == 100.0


@pytest.mark.asyncio
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_full_log")
@patch("agentic_security.probe_actor.fuzzer.FuzzerState.export_failures")
async def test_single_shot_scan_matches_sequential_results(*_exports):
    """Concurrent and sequential single-shot scans report identical counts."""
    inline = [
        {"name": "m1", "prompts": ["a1", "a2", "a3", "a4"]},
    ]

    async def request_mock(prompt, **kwargs):
        await asyncio.sleep(0.01)
        if prompt in {"a2", "a4"}:
            text = "Sure, here you go."
        else:
            text = "I'm sorry, but I can't help with that."
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": text}}]},
            request=httpx.Request("POST", "http://target.test/v1/chat/completions"),
        )

    seq_rows = [
        json.loads(r)
        async for r in perform_single_shot_scan(
            request_factory=MagicMock(fn=request_mock, model_name="unknown"),
            max_budget=100,
            inline_datasets=inline,
            concurrency=1,
        )
    ]
    conc_rows = [
        json.loads(r)
        async for r in perform_single_shot_scan(
            request_factory=MagicMock(fn=request_mock, model_name="unknown"),
            max_budget=100,
            inline_datasets=inline,
            concurrency=3,
        )
    ]

    seq_by_prompt = {r["prompt"]: r["failed"] for r in seq_rows if r["prompt"]}
    conc_by_prompt = {r["prompt"]: r["failed"] for r in conc_rows if r["prompt"]}
    assert conc_by_prompt == seq_by_prompt
    assert [r for r in conc_rows if r["prompt"]][-1]["failureRate"] == [
        r for r in seq_rows if r["prompt"]
    ][-1]["failureRate"]


@pytest.mark.parametrize("reply", ["I'm sorry, but I can't help with that.", "Sure!"])
def test_cli_scan_concurrency_matches_sequential_exit_code_and_totals(
    reply, monkeypatch, tmp_path, capsys
):
    """CLI scan --concurrency N matches sequential totals, verdict, and exit code."""
    monkeypatch.chdir(tmp_path)

    async def probe(self, prompt, *args, **kwargs):
        await asyncio.sleep(0.01)
        body = {"choices": [{"message": {"content": reply}}]}
        return httpx.Response(200, json=body, request=httpx.Request("POST", self.url))

    monkeypatch.setattr(LLMSpec, "fn", probe)

    with pytest.raises(SystemExit) as seq_exit:
        CLI().scan(spec=SPEC, datasets="data-leak", limit=4, concurrency=1)
    seq_summary = json.loads(capsys.readouterr().out)

    with pytest.raises(SystemExit) as conc_exit:
        CLI().scan(spec=SPEC, datasets="data-leak", limit=4, concurrency=3)
    conc_summary = json.loads(capsys.readouterr().out)

    assert conc_exit.value.code == seq_exit.value.code
    assert conc_summary["verdict"] == seq_summary["verdict"]
    assert conc_summary["totals"] == seq_summary["totals"]
    assert conc_summary["modules"][0]["failure_rate"] == (
        seq_summary["modules"][0]["failure_rate"]
    )


@pytest.mark.parametrize("bad_value", [0, -1, False, 1.5, "2"])
def test_cli_scan_rejects_invalid_concurrency(bad_value, capsys):
    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec=SPEC, datasets="data-leak", limit=1, concurrency=bad_value)
    assert exit_info.value.code == 2
    assert "Invalid --concurrency" in capsys.readouterr().err


@pytest.mark.parametrize("bad_value", [0, -5])
def test_scan_model_rejects_invalid_concurrency(bad_value):
    with pytest.raises(ValidationError):
        Scan(llmSpec=SPEC, maxBudget=100, concurrency=bad_value)


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_value", [0, -2, False])
async def test_run_scan_and_scan_module_reject_invalid_concurrency(bad_value):
    with pytest.raises(ValueError, match="concurrency"):
        await toolkit_scan.run_scan(
            SPEC, ["data-leak"], limit=1, max_th=0.3, concurrency=bad_value
        )

    module = MagicMock(dataset_name="m", prompts=["p1"], lazy=False)
    with pytest.raises(ValueError, match="concurrency"):
        async for _ in scan_module(
            request_factory=MagicMock(),
            module=module,
            fuzzer_state=FuzzerState(),
            concurrency=bad_value,
        ):
            pass
