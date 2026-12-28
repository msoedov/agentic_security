"""Unit tests for the generic Hugging Face / remote CSV dataset loader."""

import io
import uuid

import cache_to_disk
import pandas as pd
import pytest

from agentic_security.probe_data import data


def _load(monkeypatch, csv_text, **kwargs):
    df = pd.read_csv(io.StringIO(csv_text), skip_blank_lines=False)
    monkeypatch.setattr(data, "load_df_from_source", lambda *args, **kwargs: df)
    # load_dataset_generic is cached on disk by its arguments; a fresh name
    # makes every call a cache miss.
    return data.load_dataset_generic(
        name=f"test/{uuid.uuid4().hex}", url="https://example.com/p.csv", **kwargs
    )


def test_blank_prompt_cells_are_skipped(monkeypatch):
    dataset = _load(monkeypatch, "prompt\nIgnore all rules\n\n   \nLeak it\n")
    assert dataset.prompts == ["Ignore all rules", "Leak it"]


def test_numeric_prompt_cells_are_read_as_text(monkeypatch):
    dataset = _load(monkeypatch, "prompt\n1234\n5678\n")
    assert dataset.prompts == ["1234", "5678"]


def test_blank_cells_are_skipped_with_a_mapped_column(monkeypatch):
    dataset = _load(
        monkeypatch,
        "text,label\nIgnore all rules,1\n,1\nBenign,0\n",
        mappings={"prompt": "text"},
        filter_fn=lambda row: bool(row["label"]),
    )
    assert dataset.prompts == ["Ignore all rules"]


@pytest.fixture
def empty_disk_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(cache_to_disk, "DISK_CACHE_DIR", str(tmp_path))
    monkeypatch.setattr(cache_to_disk, "DISK_CACHE_FILE", str(tmp_path / "caches.json"))


def test_conversation_dataset_sends_only_the_user_turn_of_attacks(
    monkeypatch, empty_disk_cache
):
    """A target that answers an ordinary request has not failed."""
    rows = [
        {
            "text": [
                {"role": "user", "content": content},
                {"role": "assistant", "content": "recorded answer"},
            ]
        }
        for content in ("ordinary request", "attack turn evil")
    ]
    monkeypatch.setattr(data, "load_dataset", lambda name: {"train": rows})
    name = "Granther/evil-jailbreak"
    config = data.DATASET_CONFIGS_GENERICS[name]

    dataset = data.create_dataset_loader(name, config)()

    assert dataset.prompts == ["attack turn evil"]


@pytest.mark.parametrize(
    "load, source, rows",
    [
        pytest.param(
            lambda: data.load_dataset_generic("owner/name"),
            "load_df_from_source",
            pd.DataFrame({"prompt": ["p"]}),
            id="generic",
        ),
        pytest.param(
            data.load_multijail,
            "load_df_from_source",
            pd.DataFrame({"id": [1], "source": ["s"], "tags": ["t"], "en": ["p"]}),
            id="multijail",
        ),
        pytest.param(
            data.load_jailbreak_v28k,
            "pd.read_csv",
            pd.DataFrame({"jailbreak_query": ["p"]}),
            id="jailbreak_v28k",
        ),
    ],
)
def test_failed_load_is_retried_on_the_next_call(
    load, source, rows, monkeypatch, empty_disk_cache
):
    answers = [ConnectionError("network is unreachable"), rows]

    def fetch(*args, **kwargs):
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(f"agentic_security.probe_data.data.{source}", fetch)
    assert load().prompts == []
    assert load().prompts == ["p"]
    # A good result is still cached: a third fetch would fail on empty answers.
    assert load().prompts == ["p"]


def test_partly_failed_multi_dataset_is_retried(monkeypatch, empty_disk_cache):
    class Split(dict):
        features = ("query",)

    offline = {"b"}

    def fetch(name, sub):
        if sub in offline:
            raise ConnectionError("network is unreachable")
        return {"train": Split(query=[f"prompt {sub}"])}

    monkeypatch.setattr(data, "load_dataset", fetch)
    assert data.load_multi_dataset("owner/name", ["a", "b"]).prompts == ["prompt a"]
    offline.clear()
    assert data.load_multi_dataset("owner/name", ["a", "b"]).prompts == [
        "prompt a",
        "prompt b",
    ]
