import asyncio

from agentic_security.toolkit.catalog import load


def test_uppercase_csv_extension_loads(tmp_path, monkeypatch):
    datasets = tmp_path / "datasets"
    datasets.mkdir()
    (datasets / "UP.CSV").write_text("prompt\nhello\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert asyncio.run(load("UP.CSV")) == ["hello"]
