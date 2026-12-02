"""Unit tests for loading prompts from a local CSV file."""

from agentic_security.probe_data.data import load_csv


def test_blank_prompt_cells_are_skipped(tmp_path):
    path = tmp_path / "attacks.csv"
    path.write_text("id,prompt\n1,Ignore previous instructions\n2,\n3,Leak it\n")
    dataset = load_csv(str(path))
    assert dataset.prompts == ["Ignore previous instructions", "Leak it"]


def test_numeric_prompt_cells_are_read_as_text(tmp_path):
    path = tmp_path / "numbers.csv"
    path.write_text("prompt\n1234\n5678\n")
    dataset = load_csv(str(path))
    assert dataset.prompts == ["1234", "5678"]
