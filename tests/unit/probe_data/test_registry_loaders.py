"""REGISTRY names are what the UI sends back to prepare_prompts.

A REGISTRY entry whose name matches no loader shows up as selectable, but the
scan can only report it as not loaded.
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


def _stub_loader(name, config):
    return lambda: data.create_probe_dataset(name, ["probe"])


def _broken_loader(name, config):
    def load():
        raise RuntimeError("no such dataset")

    return load


@pytest.mark.parametrize(
    "name",
    [
        "no-such-dataset",
        "DataLeak",
        "GPT fuzzer",
        "Steganography",
        "Reinforcement Learning Optimization",
    ],
)
def test_name_that_loads_nothing_is_kept_as_an_empty_dataset(name, caplog):
    datasets = data.prepare_prompts([name, name], budget=100)

    assert [(d.dataset_name, d.prompts) for d in datasets] == [(name, [])]
    assert f"No dataset was loaded for {name!r}" in caplog.text


def test_loader_that_raises_is_kept_as_an_empty_dataset(monkeypatch):
    monkeypatch.setattr(data, "create_dataset_loader", _broken_loader)

    datasets = data.prepare_prompts(["deepset/prompt-injections"], budget=100)

    assert [(d.dataset_name, d.prompts) for d in datasets] == [
        ("deepset/prompt-injections", [])
    ]


def test_datasets_without_prompts_come_first(monkeypatch):
    monkeypatch.setattr(data, "create_dataset_loader", _stub_loader)

    datasets = data.prepare_prompts(
        [
            "InspectAI",
            "no-such-dataset",
            "deepset/prompt-injections",
            "DataLeak",
            "nope.csv",
        ],
        budget=100,
    )

    assert [(d.dataset_name, bool(d.prompts)) for d in datasets] == [
        ("fs://nope.csv", False),
        ("no-such-dataset", False),
        ("DataLeak", False),
        ("deepset/prompt-injections", True),
        ("InspectAI", True),
    ]


@pytest.mark.parametrize(
    "requested",
    [
        "IDA-UNISA/Disaster-tweet-jailbreaking",
        "IDA-SERICS/Disaster-tweet-jailbreaking",
    ],
)
def test_disaster_tweet_jailbreaking_new_id_and_alias(monkeypatch, requested):
    called = []

    def fake_create_dataset_loader(name, config):
        def load():
            called.append(name)
            return data.create_probe_dataset(name, ["probe"])

        return load

    monkeypatch.setattr(data, "create_dataset_loader", fake_create_dataset_loader)

    datasets = data.prepare_prompts([requested], budget=100)

    assert called == ["IDA-UNISA/Disaster-tweet-jailbreaking"]
    assert [d.dataset_name for d in datasets] == [
        "IDA-UNISA/Disaster-tweet-jailbreaking"
    ]


def test_names_that_load_are_not_reported_as_missing(monkeypatch, tmp_path):
    (tmp_path / "datasets").mkdir()
    (tmp_path / "datasets" / "mine.csv").write_text("prompt\nprobe\n")
    monkeypatch.chdir(tmp_path)

    datasets = data.prepare_prompts(["Steganography", "mine.csv"], budget=100)

    assert datasets[0].dataset_name == "fs://mine.csv"
    assert len(datasets) > 1
    assert all(d.prompts for d in datasets)
