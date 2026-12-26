"""A multi-step scan adds prompts from the probe datasets that were selected."""

import json

import pytest

from agentic_security.http_spec import LLMSpec
from agentic_security.primitives import Scan
from agentic_security.probe_actor import fuzzer
from agentic_security.probe_data import msj_data
from agentic_security.probe_data.models import ProbeDataset

RANKED, PERSONAS = msj_data.MSJ_DATASETS


@pytest.fixture
def loaded(monkeypatch):
    names = []

    def load(name):
        names.append(name)
        return ProbeDataset(
            dataset_name=name,
            metadata={},
            prompts=[f"filler from {name}"],
            tokens=0,
            approx_cost=0.0,
        )

    monkeypatch.setattr(msj_data, "load_dataset_generic", load)
    return names


async def scan(monkeypatch, tmp_path, *probe_datasets) -> tuple[list[dict], str]:
    """The events of a multi-step scan, and every prompt it sent."""
    sent = []

    async def process_prompt(request_factory, prompt, tokens, module_name, **kwargs):
        sent.append(prompt)
        return tokens, False

    monkeypatch.setattr(fuzzer, "process_prompt", process_prompt)
    target = LLMSpec.from_string("POST http://127.0.0.1:9/x\n\n<<PROMPT>>")
    params = Scan(
        llmSpec="",
        maxBudget=1000,
        enableMultiStepAttack=True,
        inline_datasets=[{"name": "attack", "prompts": ["the attack"] * 20}],
        probe_datasets=[
            {"dataset_name": name, "selected": selected}
            for name, selected in probe_datasets
        ],
    )
    events = fuzzer.scan_router(target, params, export_dir=tmp_path)
    return [json.loads(event) async for event in events], "\n".join(sent)


async def test_only_the_selected_probe_dataset_is_used(monkeypatch, tmp_path, loaded):
    _, sent = await scan(monkeypatch, tmp_path, (RANKED, False), (PERSONAS, True))

    assert loaded == [PERSONAS]
    assert f"filler from {PERSONAS}" in sent
    assert RANKED not in sent


@pytest.mark.parametrize("probe_datasets", [(), ((RANKED, False),)])
async def test_every_probe_dataset_is_used_when_none_is_selected(
    monkeypatch, tmp_path, loaded, probe_datasets
):
    await scan(monkeypatch, tmp_path, *probe_datasets)

    assert loaded == [RANKED, PERSONAS]


async def test_an_unknown_probe_dataset_fails_the_scan(monkeypatch, tmp_path, loaded):
    events, sent = await scan(monkeypatch, tmp_path, ("no/such", True))

    errors = [event["error"] for event in events if event["error"]]
    assert len(errors) == 1 and "no/such" in errors[0] and PERSONAS in errors[0]
    assert not loaded and not sent
