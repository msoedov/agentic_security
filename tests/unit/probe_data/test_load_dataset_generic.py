"""Unit tests for the generic Hugging Face / remote CSV dataset loader."""

import io
import uuid

import pandas as pd

from agentic_security.probe_data import data


def _load(monkeypatch, csv_text, **kwargs):
    df = pd.read_csv(io.StringIO(csv_text), skip_blank_lines=False)
    monkeypatch.setattr(data, "load_df_from_source", lambda source, is_url=False: df)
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
