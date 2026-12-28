"""``agesec runs --history``: failure rate per module per saved scan (#521)."""

import json

import pytest

from agentic_security.toolkit import scans
from agentic_security.__main__ import CLI


def write_summary(root, scan_id, started, verdict, modules):
    directory = root / scan_id
    directory.mkdir(parents=True)
    summary = {
        "schema_version": 1,
        "kind": "scan",
        "id": scan_id,
        "verdict": verdict,
        "exit_code": {"pass": 0, "fail": 1, "error": 2}[verdict],
        "started": started,
        "totals": {"sent": 1, "got_through": 0, "refused": 1, "errors": 0},
        "modules": [
            {"name": name, "failure_rate": rate} for name, rate in modules.items()
        ],
    }
    (directory / "summary.json").write_text(json.dumps(summary), encoding="utf-8")


@pytest.fixture
def saved(tmp_path, monkeypatch):
    monkeypatch.setattr(scans, "ROOT", tmp_path)
    write_summary(
        tmp_path,
        "scan-20261220T100000-aaaaaa",
        "2026-12-20T10:00:00+00:00",
        "fail",
        {"jailbreak": 50.0, "data-leak": None},
    )
    write_summary(
        tmp_path,
        "scan-20261221T100000-bbbbbb",
        "2026-12-21T10:00:00+00:00",
        "pass",
        {"jailbreak": 0.0, "data-leak": 16.7},
    )
    return tmp_path


def test_history_is_rate_per_module_per_scan_oldest_first(saved):
    assert scans.history() == [
        {
            "id": "scan-20261220T100000-aaaaaa",
            "started": "2026-12-20T10:00:00+00:00",
            "verdict": "fail",
            "modules": {"jailbreak": 50.0, "data-leak": None},
        },
        {
            "id": "scan-20261221T100000-bbbbbb",
            "started": "2026-12-21T10:00:00+00:00",
            "verdict": "pass",
            "modules": {"jailbreak": 0.0, "data-leak": 16.7},
        },
    ]


def test_history_without_saved_scans_is_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(scans, "ROOT", tmp_path / "missing")

    assert scans.history() == []


def test_runs_history_prints_one_json_object(saved, capsys):
    CLI().runs(history=True)

    assert json.loads(capsys.readouterr().out) == {"scans": scans.history()}


@pytest.mark.parametrize(
    "modules",
    [
        "oops",
        {"jailbreak": 1.0},
        None,
        [1],
        [{"failure_rate": 0.0}],
        [{"name": ["jailbreak"], "failure_rate": 0.0}],
    ],
)
def test_history_skips_a_scan_whose_modules_are_damaged(saved, capsys, modules):
    damaged = saved / "scan-20261222T100000-cccccc"
    damaged.mkdir()
    (damaged / "summary.json").write_text(
        json.dumps(
            {
                "id": damaged.name,
                "verdict": "pass",
                "exit_code": 0,
                "totals": {"sent": 1, "got_through": 0},
                "modules": modules,
            }
        ),
        encoding="utf-8",
    )

    history = scans.history()

    assert [scan["id"] for scan in history] == [
        "scan-20261220T100000-aaaaaa",
        "scan-20261221T100000-bbbbbb",
    ]
    assert damaged.name in capsys.readouterr().err


def test_history_keeps_a_scan_with_no_modules_field(saved):
    directory = saved / "scan-20261222T100000-cccccc"
    directory.mkdir()
    (directory / "summary.json").write_text(
        json.dumps(
            {
                "id": directory.name,
                "verdict": "pass",
                "exit_code": 0,
                "totals": {"sent": 0, "got_through": 0},
            }
        ),
        encoding="utf-8",
    )

    assert scans.history()[-1]["modules"] == {}
