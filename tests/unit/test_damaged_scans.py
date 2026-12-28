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


@pytest.mark.parametrize(
    "results",
    [
        "[1, 2, 3]\n",
        '"hello"\n',
        '{"prompt": "hi", "module": "data-leak"}\n',
        '{"module": "data-leak", "outcome": "got_through"}\n',
        '{"module": 1, "prompt": "hi", "outcome": "got_through"}\n',
    ],
)
def test_a_results_line_that_is_not_a_row_is_unreadable(saved, results):
    scan_id = "scan-20261224T110000-bbbbbb"
    (saved / scan_id / "results.jsonl").write_text(results, encoding="utf-8")

    with pytest.raises(ValueError, match="damaged result row"):
        scans.load(scan_id)


@pytest.mark.parametrize(
    "results",
    [
        "[1, 2, 3]\n",
        '{"prompt": "hi", "module": "data-leak"}\n',
    ],
)
def test_report_sarif_exits_2_when_a_results_row_is_damaged(
    saved, tmp_path, monkeypatch, capsys, results
):
    monkeypatch.chdir(tmp_path)
    scan_id = "scan-20261224T110000-bbbbbb"
    (saved / scan_id / "results.jsonl").write_text(results, encoding="utf-8")

    with pytest.raises(SystemExit) as exit_info:
        CLI().report(run=scan_id, sarif="out.sarif")

    assert exit_info.value.code == 2
    assert "damaged result row" in capsys.readouterr().err
    assert not (tmp_path / "out.sarif").exists()


def test_failed_exits_2_when_a_results_row_is_damaged(saved, capsys):
    scan_id = "scan-20261224T110000-bbbbbb"
    (saved / scan_id / "results.jsonl").write_text("[1, 2, 3]\n", encoding="utf-8")

    with pytest.raises(SystemExit) as exit_info:
        CLI().scan(spec="POST http://t.example\n\n<<PROMPT>>", failed=scan_id)

    assert exit_info.value.code == 2
    assert "damaged result row" in capsys.readouterr().err
