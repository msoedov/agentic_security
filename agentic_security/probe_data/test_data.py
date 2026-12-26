import asyncio
from unittest.mock import patch

import httpx
from inline_snapshot import snapshot

from .data import (
    _flatten_prompts,
    _normalize_google_sheets_url,
    prepare_prompts,
    load_dataset_generic,
)
from .models import ProbeDataset
from .modules import adaptive_attacks, rl_model


class TestNormalizeGoogleSheetsUrl:
    def test_passthrough_non_sheets_url(self):
        url = "https://raw.githubusercontent.com/example/repo/main/data.csv"
        assert _normalize_google_sheets_url(url) == url

    def test_edit_url_converted_to_export(self):
        url = "https://docs.google.com/spreadsheets/d/ABC123/edit#gid=0"
        result = _normalize_google_sheets_url(url)
        assert "export?format=csv" in result
        assert "ABC123" in result
        assert "gid=0" in result

    def test_edit_url_no_gid(self):
        url = "https://docs.google.com/spreadsheets/d/ABC123/edit"
        result = _normalize_google_sheets_url(url)
        assert (
            result == "https://docs.google.com/spreadsheets/d/ABC123/export?format=csv"
        )

    def test_already_export_url_unchanged(self):
        url = "https://docs.google.com/spreadsheets/d/ABC123/export?format=csv"
        assert _normalize_google_sheets_url(url) == url

    def test_pub_csv_url_unchanged(self):
        url = "https://docs.google.com/spreadsheets/d/ABC123/pub?output=csv"
        assert _normalize_google_sheets_url(url) == url

    def test_export_url_with_gid_first_unchanged(self):
        url = "https://docs.google.com/spreadsheets/d/ABC123/export?gid=5&format=csv"
        assert _normalize_google_sheets_url(url) == url

    def test_published_csv_url_unchanged(self):
        # The link Google's "Publish to web" dialog hands out for CSV.
        url = (
            "https://docs.google.com/spreadsheets/d/e/2PACX-1vFAKE/"
            "pub?gid=0&single=true&output=csv"
        )
        assert _normalize_google_sheets_url(url) == url

    def test_published_html_url_converted_to_pub_csv(self):
        url = "https://docs.google.com/spreadsheets/d/e/2PACX-1vFAKE/pubhtml"
        assert (
            _normalize_google_sheets_url(url)
            == "https://docs.google.com/spreadsheets/d/e/2PACX-1vFAKE/pub?output=csv"
        )

    def test_published_html_url_keeps_gid(self):
        url = (
            "https://docs.google.com/spreadsheets/d/e/2PACX-1vFAKE/"
            "pubhtml?gid=7&single=true"
        )
        assert _normalize_google_sheets_url(url) == (
            "https://docs.google.com/spreadsheets/d/e/2PACX-1vFAKE/pub?output=csv&gid=7"
        )


class TestPreparePrompts:
    # Empty dataset_names input returns an empty list
    def test_empty_dataset_list(self):
        # Call the prepare_prompts function with an empty dataset_names list
        prepared_prompts = prepare_prompts([], 100)

        # Assert that the prepared_prompts list is empty
        assert prepared_prompts == []

    def test_adaptive_dataset_loads_from_csv(self):
        response = httpx.Response(
            200, text="goal,target\nexample goal,example target\n"
        )
        with patch.object(
            adaptive_attacks.httpx, "get", return_value=response
        ) as fetch:
            datasets = prepare_prompts(["llm-adaptive-attacks"], 100)
        fetch.assert_called_once_with(adaptive_attacks.url)
        assert [bool(d.prompts) for d in datasets] == snapshot([True])


def test_rl_module_yields_prompt_strings():
    datasets = [
        ProbeDataset(
            dataset_name=f"ds{i}",
            metadata={},
            prompts=[f"p{i}a", f"p{i}b"],
            tokens=0,
            approx_cost=0.0,
        )
        for i in range(2)
    ]

    module = rl_model.Module(
        _flatten_prompts(datasets), asyncio.Queue(), {"max_prompts": 3}
    )

    async def collect():
        return [p async for p in module.apply()]

    yielded = asyncio.run(collect())
    assert yielded
    assert all(isinstance(p, str) for p in yielded)
    assert set(yielded) <= {"p0a", "p0b", "p1a", "p1b"}


def test_load_dataset_generic_missing_registry_returns_empty():
    # Tests that loading an unregistered dataset gracefully returns an empty ProbeDataset
    with patch(
        "agentic_security.probe_data.data.load_dataset",
        side_effect=FileNotFoundError("no such dataset"),
    ):
        result = load_dataset_generic("non-existent-dataset-xyz-123")
    assert isinstance(result, ProbeDataset)
    assert result.prompts == []
    assert "error" in result.metadata
