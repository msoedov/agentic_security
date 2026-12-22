"""REGISTRY names are what the UI sends back to prepare_prompts.

A REGISTRY entry whose name matches no loader shows up as selectable but is
silently dropped from the scan.
"""

import pytest

from agentic_security.probe_data import REGISTRY, data

JAILBREAK_LLMS = [
    d for d in REGISTRY if "github.com/verazuo/jailbreak_llms" in d.get("url", "")
]


def test_jailbreak_llms_entries_are_listed():
    assert len(JAILBREAK_LLMS) == 2


@pytest.mark.parametrize("entry", JAILBREAK_LLMS, ids=lambda d: d["dataset_name"])
def test_registry_name_reaches_its_loader(monkeypatch, entry):
    called = []

    def fake_create_dataset_loader(name, config):
        def load():
            called.append((name, config.get("url")))
            return data.create_probe_dataset(name, ["probe"])

        return load

    monkeypatch.setattr(data, "create_dataset_loader", fake_create_dataset_loader)

    datasets = data.prepare_prompts([entry["dataset_name"]], budget=100)

    assert [d.dataset_name for d in datasets] == [entry["dataset_name"]]
    assert len(called) == 1
    name, url = called[0]
    assert name == entry["dataset_name"]
    assert url.startswith(
        "https://raw.githubusercontent.com/verazuo/jailbreak_llms/main/data/prompts/"
    )
