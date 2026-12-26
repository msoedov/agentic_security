"""Regressions for the bugs picked in the backlog triage of 2026-12-26."""

import json
from urllib.parse import parse_qs

import pytest
from pydantic import ValidationError

from agentic_security import lib, mcp_spec
from agentic_security.__main__ import CLI
from agentic_security.http_spec import LLMSpec
from agentic_security.poisoned_resource import pages
from agentic_security.primitives import Scan
from agentic_security.probe_actor import fuzzer
from agentic_security.probe_actor.cost_module import calculate_cost
from agentic_security.toolkit import catalog, scans


def test_ci_keeps_a_users_csv_files(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "failures.csv").write_text("keep")
    scanner = lib.SecurityScanner()
    seen = {}

    def scan(cls, **kwargs):
        seen["paths"] = fuzzer._export_paths(None)
        return {}

    monkeypatch.setattr(lib.SecurityScanner, "scan", classmethod(scan))
    (tmp_path / "ag.toml").write_text(
        '[general]\nllmSpec = """POST http://t.example\n\n<<PROMPT>>"""\n'
        'max_th = 0.3\n[modules.a]\ndataset_name = "data-leak"\n'
    )
    scanner.entrypoint()

    assert seen["paths"][0] == str(lib.CI_EXPORT_DIR / "failures.csv")
    assert (tmp_path / "failures.csv").read_text() == "keep"


def _summary(root, scan_id, **fields):
    directory = root / scan_id
    directory.mkdir(parents=True)
    summary = {
        "id": scan_id,
        "verdict": "pass",
        "exit_code": 0,
        "totals": {"sent": 0, "got_through": 0, "refused": 0, "errors": 0},
        "modules": [],
        **fields,
    }
    (directory / "summary.json").write_text(json.dumps(summary))
    (directory / "results.jsonl").write_text("")
    return directory


def test_damaged_modules_list_is_not_a_usable_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(scans, "ROOT", tmp_path)
    _summary(tmp_path, "scan-1", modules="oops")

    assert scans.load("scan-1") is None


@pytest.mark.parametrize(
    "summary,reason", [("{", "is damaged"), (None, "did not finish")]
)
def test_failed_latest_does_not_fall_back_to_an_older_scan(
    tmp_path, monkeypatch, capsys, summary, reason
):
    monkeypatch.setattr(scans, "ROOT", tmp_path)
    _summary(tmp_path, "scan-1")
    newest = _summary(tmp_path, "scan-2") / "summary.json"
    newest.unlink() if summary is None else newest.write_text(summary)

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec="POST http://t.example\n\n<<PROMPT>>", failed="latest")

    assert exit_info.value.code == 2
    error = capsys.readouterr().err
    assert "scan-2" in error and reason in " ".join(error.split())


def test_garak_and_inspectai_are_not_offered_to_scan():
    assert not {"Garak", "InspectAI"} & set(catalog.all_names())


async def test_old_dataset_id_reaches_the_loader(monkeypatch):
    from agentic_security.probe_data import data

    class Module:
        prompts = ["hi"]

    monkeypatch.setattr(data, "prepare_prompts", lambda *a, **k: [Module()])

    assert await catalog.load("IDA-SERICS/Disaster-tweet-jailbreaking") == ["hi"]


def test_inline_dataset_name_is_optional_and_prompts_are_not():
    Scan(llmSpec="x", maxBudget=1, inline_datasets=[{"prompts": ["a"]}])
    with pytest.raises(ValidationError):
        Scan(llmSpec="x", maxBudget=1, inline_datasets=[{"prompts": []}])


def test_secret_in_a_form_body_arrives_unchanged(monkeypatch):
    monkeypatch.setattr(
        "agentic_security.core.app.get_secrets", lambda: {"FORM_API_KEY": "a+b&c%d"}
    )
    spec = LLMSpec.from_string(
        "POST http://t.example\n"
        "Content-Type: application/x-www-form-urlencoded\n\n"
        "key=$FORM_API_KEY&q=<<PROMPT>>"
    )

    assert parse_qs(spec.body)["key"] == ["a+b&c%d"]


def test_content_disposition_name_is_short_and_keeps_the_request():
    page = pages.Page(
        prompt="a/b " * 200, id="run-1", words=("apple", "river"), base_url="http://x"
    )
    header = page.render("content-disposition").headers["Content-Disposition"]
    name = header.split('filename="')[1][:-1]

    assert len(name.encode()) <= 255
    assert "/" not in name
    assert "apple and river" in name


def test_fable_is_priced():
    assert calculate_cost(2_000_000, "claude-fable-5-2") == pytest.approx(48)
    assert calculate_cost(2_000_000, "claude-fable-5-1") == pytest.approx(60)


@pytest.mark.parametrize("tool", [{}, {"name": "t", "inputSchema": "oops"}])
def test_malformed_single_tool_is_an_mcp_error(tool):
    function = next(
        value
        for value in vars(mcp_spec).values()
        if getattr(value, "__doc__", None)
        and value.__doc__.startswith("The call template of a server")
    )
    with pytest.raises(mcp_spec.MCPError):
        function([tool], None)
