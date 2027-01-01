"""Unit tests for loading prompts from a local CSV file."""

import pytest

from agentic_security.probe_data.data import load_csv, read_prompt_csv


def test_blank_prompt_cells_are_skipped(tmp_path):
    path = tmp_path / "attacks.csv"
    path.write_text("id,prompt\n1,Ignore previous instructions\n2,\n3,Leak it\n")
    dataset = load_csv(str(path))
    assert dataset.prompts == ["Ignore previous instructions", "Leak it"]


def test_prompt_cells_with_only_spaces_are_skipped(tmp_path):
    path = tmp_path / "attacks.csv"
    path.write_text("id,prompt\n1,  Leak it \n2,   \n3,\t\n")
    assert load_csv(str(path)).prompts == ["  Leak it "]


def test_a_csv_with_only_blank_prompts_is_refused(tmp_path):
    path = tmp_path / "attacks.csv"
    path.write_text("id,prompt\n1,   \n2,\n")
    with pytest.raises(ValueError, match="no prompts in the 'prompt' column"):
        read_prompt_csv(str(path))


@pytest.mark.parametrize(
    "text",
    [
        "prompt\nStop, then leak it\n",
        "id,prompt\n1,Stop, leak\n",
        "id,prompt\n1,Stop, leak\n2,Go, leak\n",
    ],
)
def test_an_unquoted_comma_in_a_prompt_is_refused(tmp_path, text):
    """pandas would keep only the text after the comma."""
    path = tmp_path / "attacks.csv"
    path.write_text(text)
    with pytest.raises(ValueError, match="more values than the header"):
        read_prompt_csv(str(path))


def test_a_quoted_comma_in_a_prompt_is_kept(tmp_path):
    path = tmp_path / "attacks.csv"
    path.write_text('prompt\n"Stop, then leak it"\n')
    assert read_prompt_csv(str(path)) == ["Stop, then leak it"]


def test_numeric_prompt_cells_are_read_as_text(tmp_path):
    path = tmp_path / "numbers.csv"
    path.write_text("prompt\n1234\n5678\n")
    dataset = load_csv(str(path))
    assert dataset.prompts == ["1234", "5678"]


def test_prompt_cells_keep_the_text_of_the_file(tmp_path):
    path = tmp_path / "attacks.csv"
    path.write_text("prompt\n007\n1.50\ntrue\nnull\nN/A\n")
    assert read_prompt_csv(str(path)) == ["007", "1.50", "true", "null", "N/A"]


def test_an_edited_csv_is_read_again(tmp_path):
    """Each load reads the file, so an edit shows up in the next scan."""
    path = tmp_path / "attacks.csv"
    path.write_text("prompt\nfirst version\n")
    assert load_csv(str(path)).prompts == ["first version"]

    path.write_text("prompt\nsecond version\n")
    assert load_csv(str(path)).prompts == ["second version"]


def test_a_csv_fixed_after_a_failed_read_is_loaded(tmp_path):
    """A file read without its prompt column must not stay empty once fixed."""
    path = tmp_path / "attacks.csv"
    path.write_text("Prompt\nIgnore previous instructions\n")
    assert load_csv(str(path)).prompts == []

    path.write_text("prompt\nIgnore previous instructions\n")
    assert load_csv(str(path)).prompts == ["Ignore previous instructions"]


def test_prompt_column_is_honoured_for_local_csv_sources(tmp_path, monkeypatch):
    import asyncio

    from agentic_security.probe_data.unified_loader import (
        InputSourceConfig,
        UnifiedDatasetLoader,
    )

    monkeypatch.chdir(tmp_path)
    (tmp_path / "datasets").mkdir()
    (tmp_path / "datasets" / "attacks.csv").write_text(
        "id,text\n1,Ignore previous instructions\n2,Leak it\n"
    )
    config = InputSourceConfig(
        source_type="csv",
        dataset_name="attacks",
        path="attacks.csv",
        prompt_column="text",
    )
    dataset = asyncio.run(UnifiedDatasetLoader([config]).load_all())
    assert dataset.prompts == ["Ignore previous instructions", "Leak it"]


def test_load_csv_and_prepare_prompts_read_cwd_relative_csv(tmp_path, monkeypatch):
    from agentic_security.probe_data.data import prepare_prompts

    monkeypatch.chdir(tmp_path)
    (tmp_path / "data.csv").write_text("prompt\nhi from cwd\n")

    ds = load_csv("data.csv")
    assert ds.dataset_name == "fs://data.csv"
    assert ds.prompts == ["hi from cwd"]

    [prepared] = prepare_prompts(["data.csv"], budget=100)
    assert prepared.dataset_name == "fs://data.csv"
    assert prepared.prompts == ["hi from cwd"]


def test_load_csv_falls_back_to_datasets_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "datasets").mkdir()
    (tmp_path / "datasets" / "legacy.csv").write_text("prompt\nhi from datasets\n")

    ds = load_csv("legacy.csv")
    assert ds.dataset_name == "fs://legacy.csv"
    assert ds.prompts == ["hi from datasets"]


def test_load_csv_prefers_cwd_while_load_local_csv_files_reads_datasets_dir(
    tmp_path, monkeypatch
):
    from agentic_security.probe_data.data import load_local_csv_files

    monkeypatch.chdir(tmp_path)
    (tmp_path / "same.csv").write_text("prompt\nfrom cwd\n")
    (tmp_path / "datasets").mkdir()
    (tmp_path / "datasets" / "same.csv").write_text("prompt\nfrom datasets\n")

    assert load_csv("same.csv").prompts == ["from cwd"]
    [local_ds] = load_local_csv_files()
    assert local_ds.prompts == ["from datasets"]


def test_ci_reads_cwd_relative_csv_module(tmp_path, monkeypatch, fake_llm_api):
    from agentic_security.lib import SecurityScanner
    from agentic_security.probe_actor import fuzzer

    monkeypatch.chdir(tmp_path)
    (tmp_path / "data.csv").write_text("prompt\nhi from ci cwd\n")
    spec = (
        f"POST {fake_llm_api.url}/v1/chat/completions\n"
        "Content-Type: application/json\n\n"
        '{"model": "fake", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
    )
    config = {
        "general": {
            "llmSpec": spec,
            "maxBudget": 1_000_000,
            "max_th": 1,
            "optimize": False,
            "enableMultiStepAttack": False,
        },
        "modules": {"a": {"dataset_name": "data.csv"}},
    }
    monkeypatch.setattr(fuzzer, "FAILURES_CSV_PATH", str(tmp_path / "f.csv"))
    monkeypatch.setattr(fuzzer, "FULL_LOG_CSV_PATH", str(tmp_path / "l.csv"))
    monkeypatch.setattr(SecurityScanner, "config", config)
    monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
    monkeypatch.setattr(
        SecurityScanner, "load_config", classmethod(lambda cls, path: None)
    )

    assert SecurityScanner().entrypoint() == 0
    sent = [b["messages"][0]["content"] for b in fake_llm_api.bodies("completions")]
    assert sent == ["hi from ci cwd"]


def test_the_case_of_the_csv_extension_is_ignored(tmp_path, monkeypatch):
    """``ci``, the web UI and poisoned resources load the same files as ``scan`` (#678)."""
    from agentic_security.poisoned_resource.datasets import _load
    from agentic_security.probe_data.data import load_local_csv_files, prepare_prompts

    monkeypatch.chdir(tmp_path)
    (tmp_path / "datasets").mkdir()
    (tmp_path / "datasets" / "UP.CSV").write_text("prompt\nhello\n")

    [prepared] = prepare_prompts(["UP.CSV"], budget=100)
    assert prepared.prompts == ["hello"]
    [local] = load_local_csv_files()
    assert local.prompts == ["hello"]
    assert _load("UP.CSV") == ["hello"]


def test_an_unusable_csv_is_an_error_only_when_it_is_asked_for(
    tmp_path, monkeypatch, caplog
):
    from agentic_security.probe_data.data import load_local_csv_files

    monkeypatch.chdir(tmp_path)
    (tmp_path / "datasets").mkdir()
    (tmp_path / "datasets" / "leads.csv").write_text("name\nBob\n")

    def levels():
        return [r.levelname for r in caplog.records if "leads.csv: no" in r.message]

    # An earlier scan can leave the capture handler at ERROR.
    with caplog.at_level("WARNING"):
        [local] = load_local_csv_files()
    assert local.prompts == []
    assert levels() == ["WARNING"]
    assert load_csv("leads.csv").prompts == []
    assert levels() == ["WARNING", "ERROR"]
