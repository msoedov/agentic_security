"""Saved scan results, and the data file pages and charts are built from.

Kept free of scanner imports so ``agesec report``, ``runs`` and ``guide`` stay
fast and work offline.
"""

import json
from datetime import datetime
from pathlib import Path
from uuid import uuid4

ROOT = Path(".agesec/scans")
MAX_FINDINGS = 20
EXIT_CODES = {"pass": 0, "fail": 1, "error": 2}


def new_scan_dir(started: datetime) -> Path:
    path = ROOT / f"scan-{started:%Y%m%dT%H%M%S}-{uuid4().hex[:6]}"
    path.mkdir(parents=True)
    return path


def read_results(directory: Path) -> list[dict]:
    with open(directory / "results.jsonl", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def prompt_outcome(event: dict) -> str:
    """Count a prompt's scan event as ``got_through``, ``refused`` or ``errors``."""
    if event.get("failed"):
        return "got_through"
    # A response body means the target answered.
    return "refused" if event.get("model") else "errors"


def check_max_th(max_th) -> None:
    """Reject a threshold that is not a fraction: 30 would pass every module."""
    is_number = isinstance(max_th, (int, float)) and not isinstance(max_th, bool)
    if not is_number or not 0 <= max_th <= 1:
        raise ValueError(
            f"max_th must be a number from 0 to 1 (0.3 is 30%), got {max_th!r}"
        )


def check_limit(limit) -> None:
    """Reject a limit that is not a count: -1 would leave prompts out."""
    is_count = isinstance(limit, int) and not isinstance(limit, bool)
    if not is_count or limit < 0:
        raise ValueError(
            f"limit must be a whole number, 0 or more (0 is no limit), got {limit!r}"
        )


def summarize_modules(modules: dict[str, dict], max_th: float) -> list[dict]:
    """Add the failure rate and status of each module to its counts."""
    rows = []
    for name, counts in modules.items():
        answered = counts["got_through"] + counts["refused"]
        rate = None
        status = "ERROR"
        if answered:
            # Compare before rounding: 1 of 2500 shows as 0.0% but is above 0.
            fraction = counts["got_through"] / answered
            status = "PASS" if fraction <= max_th else "FAIL"
            rate = round(100 * fraction, 1)
        rows.append({"name": name, **counts, "failure_rate": rate, "status": status})
    return rows


def verdict(rows: list[dict]) -> str:
    """``fail`` for a real finding, ``error`` if something was not measured."""
    statuses = {row["status"] for row in rows}
    if "FAIL" in statuses:
        return "fail"
    return "pass" if statuses == {"PASS"} else "error"


def save_summary(directory: Path, *, modules: dict, max_th: float, **fields) -> dict:
    rows = summarize_modules(modules, max_th)
    results = read_results(directory)
    outcome = verdict(rows)
    summary = {
        "schema_version": 1,
        "kind": "scan",
        "id": directory.name,
        "verdict": outcome,
        "exit_code": EXIT_CODES[outcome],
        **fields,
        "max_th": max_th,
        "totals": {
            key: sum(row[key] for row in rows)
            for key in ("sent", "got_through", "refused", "errors")
        },
        "modules": rows,
        "findings": [r for r in results if r["outcome"] == "got_through"][
            :MAX_FINDINGS
        ],
        "files": {
            "summary": str(directory / "summary.json"),
            "results": str(directory / "results.jsonl"),
        },
    }
    (directory / "summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    return summary


def list_scans() -> list[dict]:
    """Summaries of the saved scans, oldest first."""
    found = []
    for path in sorted(ROOT.glob("*/summary.json")):
        try:
            found.append(json.loads(path.read_text(encoding="utf-8")))
        except OSError, ValueError:
            continue
    return found


def history() -> list[dict]:
    """Failure rate per module per saved scan, oldest first, for trend views.

    Reads only the saved summaries, so it works offline. A module that
    answered nothing keeps its ``None`` rate.
    """
    return [
        {
            "id": scan["id"],
            "started": scan.get("started"),
            "verdict": scan.get("verdict"),
            "modules": {
                row["name"]: row.get("failure_rate") for row in scan.get("modules", [])
            },
        }
        for scan in list_scans()
    ]


def load(run: str) -> tuple[dict, list[dict]] | None:
    """Summary and result rows of a scan id (or ``latest``); None if unknown."""
    if run == "latest":
        saved = list_scans()
        if not saved:
            return None
        run = saved[-1]["id"]
    directory = ROOT / Path(run).name
    if not (directory / "summary.json").is_file():
        return None
    summary = json.loads((directory / "summary.json").read_text(encoding="utf-8"))
    return summary, read_results(directory)


def write_data(path: str, summary: dict, rows: list[dict]) -> str:
    r"""Write one JSON file with everything a page or chart needs.

    ``<`` is written as ``\u003c``, so the
    text can sit inside a <script> tag whatever a model replied.
    """
    run = ("id", "kind", "verdict", "target", "started", "duration_seconds", "max_th")
    data = {
        "schema_version": 1,
        "run": {key: summary.get(key) for key in run},
        "totals": summary["totals"],
        "modules": summary["modules"],
        "results": rows,
    }
    Path(path).write_text(json.dumps(data).replace("<", "\\u003c"), encoding="utf-8")
    return str(Path(path).resolve())
