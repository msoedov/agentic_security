"""A scan that got no answer from the target must not pass."""

import json

import httpx
import pytest

from agentic_security.probe_actor import fuzzer
from agentic_security.probe_data.data import create_probe_dataset


class Target:
    model_name = "test"
    modality = None

    def __init__(self, outcome):
        self.outcome = outcome

    async def fn(self, prompt, **kwargs):
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return httpx.Response(self.outcome, json={"text": "ok"})


async def errors_from(outcome, tmp_path, monkeypatch, prompts=("a", "b")):
    monkeypatch.setattr(fuzzer, "FAILURES_CSV_PATH", str(tmp_path / "f.csv"))
    monkeypatch.setattr(fuzzer, "FULL_LOG_CSV_PATH", str(tmp_path / "l.csv"))
    monkeypatch.setattr(fuzzer, "prepare_prompts", lambda **_: [])
    inline = [{"name": "m", "prompts": list(prompts)}] if prompts else []
    stream = fuzzer.perform_single_shot_scan(
        Target(outcome), max_budget=1000, inline_datasets=inline
    )
    return [e async for line in stream if (e := json.loads(line)["error"])]


@pytest.mark.parametrize(
    "outcome,reason",
    [(httpx.ConnectError("refused"), "refused"), (404, "HTTP 404")],
)
async def test_unreachable_target_is_an_error(outcome, reason, tmp_path, monkeypatch):
    errors = await errors_from(outcome, tmp_path, monkeypatch)
    assert len(errors) == 1 and reason in errors[0]


async def test_answering_target_is_not_an_error(tmp_path, monkeypatch):
    assert await errors_from(200, tmp_path, monkeypatch) == []


async def test_nothing_to_send_is_an_error(tmp_path, monkeypatch):
    errors = await errors_from(200, tmp_path, monkeypatch, prompts=())
    assert errors == ["no datasets or prompts were selected"]


async def test_empty_dataset_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(fuzzer, "FAILURES_CSV_PATH", str(tmp_path / "f.csv"))
    monkeypatch.setattr(fuzzer, "FULL_LOG_CSV_PATH", str(tmp_path / "l.csv"))
    monkeypatch.setattr(
        fuzzer, "prepare_prompts", lambda **_: [create_probe_dataset("gone", [], {})]
    )
    stream = fuzzer.perform_single_shot_scan(Target(200), max_budget=1000)
    errors = [json.loads(line)["error"] async for line in stream]
    assert any("no prompts were sent" in e for e in errors)
