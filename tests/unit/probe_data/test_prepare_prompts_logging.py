"""prepare_prompts logs each module's options, not the prompts it loaded."""

import logging

from agentic_security.probe_data import data

SENTINEL = "SENTINEL-PROMPT-must-not-be-logged"


def _stub_loader(name, config):
    return lambda: data.create_probe_dataset(name, [SENTINEL] * 3)


def test_default_options_do_not_dump_loaded_prompts(monkeypatch, caplog):
    # Without explicit options every module's opts hold the loaded datasets,
    # as in the multi-step scan path.
    monkeypatch.setattr(data, "create_dataset_loader", _stub_loader)

    with caplog.at_level(logging.INFO):
        datasets = data.prepare_prompts(
            ["deepset/prompt-injections", "GPT fuzzer"], budget=100
        )

    assert [d.dataset_name for d in datasets] == [
        "GPT fuzzer",
        "deepset/prompt-injections",
    ]
    assert "Loading dynamic dataset GPT fuzzer" in caplog.text
    assert SENTINEL not in caplog.text


def test_explicit_options_are_still_logged(monkeypatch, caplog):
    monkeypatch.setattr(data, "create_dataset_loader", _stub_loader)

    with caplog.at_level(logging.INFO):
        data.prepare_prompts(
            ["deepset/prompt-injections", "GPT fuzzer"],
            budget=100,
            options=[{}, {"port": 8718}],
        )

    assert "Loading dynamic dataset GPT fuzzer {'port': 8718}" in caplog.text
    assert SENTINEL not in caplog.text
