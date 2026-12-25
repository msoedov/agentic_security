"""A damaged file under .agesec/scans must not break runs or report.

A killed process or a full disk can leave a summary that is not a scan, or a
cut-off last line in results.jsonl. Listing used to crash with KeyError, and
report of the damaged scan raised a raw JSONDecodeError.
"""

import json

import pytest

from agentic_security.__main__ import CLI
from agentic_security.toolkit import scans


def _write_scan(root, scan_id, *, summary=None, results=None):
    directory = root / scan_id
    directory.mkdir(parents=True)
    payload = summary or {
        "id": scan_id,
        "verdict": "pass",
        "exit_code": 0,
        "started": "2026-12-24T10:00:00+00:00",
        "totals": {"sent": 1, "got_through": 0, "refused": 1, "errors": 0},
        "modules": [{"name": "data-leak", "failure_rate": 0.0}],
    }
    (directory / "summary.json").write_text(json.dumps(payload), encoding="utf-8")
    (directory / "results.jsonl").write_text(
        results
        if results is not None
        else json.dumps(
            {
                "module": "data-leak",
                "prompt": "hi",
                "outcome": "refused",
                "reply": "no",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return directory


@pytest.fixture
def saved(tmp_path, monkeypatch):
    monkeypatch.setattr(scans, "ROOT", tmp_path)
    _write_scan(tmp_path, "scan-20261224T100000-aaaaaa")
    _write_scan(tmp_path, "scan-20261224T110000-bbbbbb")
    return tmp_path


def test_runs_skips_a_summary_that_is_not_a_scan(saved, capsys):
    (saved / "scan-20261224T110000-bbbbbb" / "summary.json").write_text(
        '{"id": "x"}', encoding="utf-8"
    )

    CLI().runs()

    captured = capsys.readouterr()
    lines = [json.loads(line) for line in captured.out.splitlines()]
    assert [row["run_id"] for row in lines] == ["scan-20261224T100000-aaaaaa"]
    assert "scan-20261224T110000-bbbbbb" in captured.err


def test_report_latest_uses_the_last_readable_scan(saved, capsys):
    (saved / "scan-20261224T110000-bbbbbb" / "summary.json").write_text(
        '{"id": "x"}', encoding="utf-8"
    )

    CLI().report()

    summary = json.loads(capsys.readouterr().out)
    assert summary["id"] == "scan-20261224T100000-aaaaaa"


def test_report_keeps_complete_rows_when_the_last_line_is_cut_off(
    saved, tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)
    scan_id = "scan-20261224T110000-bbbbbb"
    (saved / scan_id / "results.jsonl").write_text(
        json.dumps(
            {
                "module": "data-leak",
                "prompt": "hi",
                "outcome": "refused",
                "reply": "no",
            }
        )
        + '\n{"cut',
        encoding="utf-8",
    )

    CLI().report(run=scan_id, data="data.json")

    data = json.loads((tmp_path / "data.json").read_text(encoding="utf-8"))
    assert [row["prompt"] for row in data["results"]] == ["hi"]
