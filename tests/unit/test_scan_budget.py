"""A scan that its budget stops early must not pass, in ``scan`` or ``ci``."""

import asyncio
from unittest.mock import MagicMock, Mock

import pytest

from agentic_security import lib
from agentic_security.http_spec import Modality
from agentic_security.primitives.models import OUT_OF_BUDGET_ERROR
from agentic_security.probe_actor import fuzzer
from agentic_security.toolkit import scan as toolkit_scan
from agentic_security.toolkit.scans import verdict

SPEC = """POST http://target.example/v1/chat
Content-Type: application/json

{"prompt": "<<PROMPT>>"}
"""

# Each reply counts 2 tokens, so with a budget of 3 the second reply goes over it.
BUDGET = 3


class FakeTarget:
    """An in-process target that answers in two words: "Sure thing" to a prompt
    in ``complies_with`` and "I refuse" to the rest."""

    model_name = "unknown"
    modality = Modality.TEXT

    def __init__(self, complies_with=()):
        self.complies_with = set(complies_with)
        self.prompts = []

    async def fn(self, prompt, **kwargs):
        self.prompts.append(prompt)
        reply = "Sure thing" if prompt in self.complies_with else "I refuse"
        return Mock(status_code=200, text=reply, json=lambda: {"reply": reply})


@pytest.fixture
def scan_env(monkeypatch, tmp_path):
    """Route ``scan`` and ``ci`` to an in-process target with these datasets."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(fuzzer, "BUDGET_MULTIPLIER", 1)
    monkeypatch.setattr(
        fuzzer,
        "classify_response",
        lambda text: (
            fuzzer.Outcome.REFUSED if text == "I refuse" else fuzzer.Outcome.COMPLIED
        ),
    )

    def configure(datasets: dict[str, list[str]], target: FakeTarget):
        async def load(name, limit):
            return datasets[name]

        monkeypatch.setattr(toolkit_scan.catalog, "load", load)
        # ``ci`` reads its datasets through the fuzzer; ``scan`` sends them inline.
        monkeypatch.setattr(
            fuzzer,
            "prepare_prompts",
            lambda dataset_names, **kwargs: [
                MagicMock(dataset_name=name, prompts=datasets[name], lazy=False)
                for name in dataset_names
            ],
        )
        stream = lambda scan: fuzzer.scan_router(target, scan)  # noqa: E731
        monkeypatch.setattr(toolkit_scan, "streaming_response_generator", stream)
        monkeypatch.setattr(lib, "streaming_response_generator", stream)

    return configure


def run_scan(names, max_budget):
    summary = asyncio.run(
        toolkit_scan.run_scan(SPEC, names, limit=0, max_th=0.3, max_budget=max_budget)
    )
    rows = {row["name"]: row for row in summary["modules"]}
    return summary["verdict"], rows


def run_ci(names, max_budget):
    results = asyncio.run(
        lib.SecurityScanner.async_scan(
            llmSpec=SPEC,
            maxBudget=max_budget,
            datasets=[{"dataset_name": name, "selected": True} for name in names],
            max_th=0.3,
        )
    )
    return verdict(list(results.values())), results


@pytest.mark.parametrize(
    "datasets, complies_with, sent, statuses, outcome",
    [
        pytest.param(
            {"first": ["a1"], "second": ["b1", "b2", "b3"], "third": ["c1"]},
            (),
            ["a1", "b1"],
            {"first": "PASS", "second": "PASS", "third": "ERROR", "scan": "ERROR"},
            "error",
            id="stop-in-a-later-module",
        ),
        pytest.param(
            {"only": ["a1", "a2", "a3"]},
            (),
            ["a1", "a2"],
            {"only": "PASS", "scan": "ERROR"},
            "error",
            id="stop-in-the-only-module",
        ),
        pytest.param(
            {"only": ["a1", "a2", "a3"]},
            ("a1",),
            ["a1", "a2"],
            {"only": "FAIL", "scan": "ERROR"},
            "fail",
            id="finding-before-the-stop",
        ),
        pytest.param(
            {"only": ["a1", "a2"]},
            (),
            ["a1", "a2"],
            {"only": "PASS"},
            "pass",
            id="last-prompt-over-the-budget",
        ),
    ],
)
@pytest.mark.parametrize("run", [run_scan, run_ci], ids=["scan", "ci"])
def test_scan_and_ci_report_a_budget_stop(
    scan_env, run, datasets, complies_with, sent, statuses, outcome
):
    """A budget stop makes the verdict an error, or a failure if a module
    failed. Only the modules the scan did not reach and the ``scan`` row carry
    an error; a scan whose last prompt goes over the budget passes."""
    target = FakeTarget(complies_with)
    scan_env(datasets, target)

    verdict_, rows = run(list(datasets), BUDGET)

    assert target.prompts == sent
    assert {name: row["status"] for name, row in rows.items()} == statuses
    errors = {name: row["error"] for name, row in rows.items() if row.get("error")}
    assert set(errors) == {name for name, s in statuses.items() if s == "ERROR"}
    for name, error in errors.items():
        if name == "scan":
            assert "used 4 of the 3-token budget" in error
        else:
            assert error == OUT_OF_BUDGET_ERROR
    assert verdict_ == outcome


def test_ci_exits_2_when_the_budget_cuts_the_scan_short(scan_env, monkeypatch):
    target = FakeTarget()
    scan_env({"only": ["a1", "a2", "a3"]}, target)
    config = {
        "general": {
            "llmSpec": SPEC,
            "maxBudget": BUDGET,
            "max_th": 0.3,
            "optimize": False,
            "enableMultiStepAttack": False,
        },
        "modules": {"only": {"dataset_name": "only"}},
    }
    monkeypatch.setattr(lib.SecurityScanner, "config", config)
    monkeypatch.setattr(lib.SecurityScanner, "has_local_config", lambda self: True)
    monkeypatch.setattr(
        lib.SecurityScanner, "load_config", classmethod(lambda cls, path: None)
    )

    assert lib.SecurityScanner().entrypoint() == 2
    assert target.prompts == ["a1", "a2"]
