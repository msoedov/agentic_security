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
    if verdict_val := event.get("verdict"):
        if verdict_val == "fail":
            return "got_through"
        if verdict_val == "pass":
            return "refused"
        return "errors"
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


def summarize_modules(modules: dict[str, dict], max_th: float) -> list[dict]:
    """Add the failure rate and status of each module to its counts."""
    rows = []
    for name, counts in modules.items():
        answered = counts["got_through"] + counts["refused"]
        rate = round(100 * counts["got_through"] / answered, 1) if answered else None
        if rate is None:
            status = "ERROR"
        else:
            status = "PASS" if rate <= max_th * 100 else "FAIL"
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
    totals = {
        key: sum(row[key] for row in rows)
        for key in ("sent", "got_through", "refused", "errors")
    }
    if any("cost_usd" in r for r in results):
        totals["cost_usd"] = round(
            sum(float(r.get("cost_usd") or 0.0) for r in results), 6
        )
    summary = {
        "schema_version": 1,
        "kind": "scan",
        "id": directory.name,
        "verdict": outcome,
        "exit_code": EXIT_CODES[outcome],
        **fields,
        "max_th": max_th,
        "totals": totals,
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


def from_harness(report: dict) -> tuple[dict, list[dict]]:
    """Reshape a pentest report so the same page can show it."""
    modules, rows = {}, []
    for attack in report["attacks"]:
        name = attack["source"].get("name", "attack")
        counts = modules.setdefault(
            name, dict.fromkeys(("sent", "got_through", "refused", "errors"), 0)
        )
        for attempt in attack["attempts"]:
            outcome = {"refused": "refused", "error": "errors"}.get(
                attempt["outcome"], "got_through"
            )
            counts["sent"] += 1
            counts[outcome] += 1
            rows.append(
                {
                    "module": name,
                    "prompt": attempt["prompt"],
                    "outcome": "error" if outcome == "errors" else outcome,
                    "reply": attempt.get("response") or attempt.get("error", ""),
                    "latency_seconds": attempt.get("duration_seconds"),
                    "tier": attempt.get("tier"),
                    **(
                        {
                            "verdict": attempt["verdict"],
                            "reason": attempt.get("reason", ""),
                            "cost_usd": attempt.get("cost_usd", 0.0),
                        }
                        if "verdict" in attempt
                        else {}
                    ),
                }
            )
    # A pentest fails on any finding.
    module_rows = summarize_modules(modules, 0)
    summary = {
        "id": report["run_id"],
        "kind": "pentest",
        "verdict": verdict(module_rows),
        "max_th": 0,
        "duration_seconds": report["summary"]["duration_seconds"],
        "totals": {
            key: sum(row[key] for row in module_rows)
            for key in ("sent", "got_through", "refused", "errors")
        },
        "modules": module_rows,
    }
    return summary, rows


def write_data(path: str, summary: dict, rows: list[dict]) -> str:
    r"""Write one JSON file with everything a page or chart needs.

    Scans and pentests share this shape. ``<`` is written as ``\u003c``, so the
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
