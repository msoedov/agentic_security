"""SARIF 2.1.0 output for scan findings.

Kept free of scanner imports so ``agesec report`` stays fast and works offline.
Model replies are never written: they can contain leaked data.
"""

import hashlib
import json
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from agentic_security.redact import redact

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_TEXT = 200


def _short(text: str) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= MAX_TEXT else text[: MAX_TEXT - 3] + "..."


def _fingerprint(module: str, prompt: str) -> str:
    return hashlib.sha256(f"{module}\n{prompt}".encode()).hexdigest()


def _tool_version() -> dict:
    """The driver's ``version`` field, or nothing in a checkout that is not installed."""
    try:
        return {"version": version("agentic_security")}
    except PackageNotFoundError:
        return {}


def all_measured(summary: dict) -> bool:
    """True when the scan finished and every module passed or failed, none ``ERROR``.

    Code scanning closes earlier alerts that are missing from an upload, so a
    scan that skipped a module must not upload a log that looks complete.
    """
    if summary.get("incomplete"):
        return False
    modules = summary.get("modules", [])
    if "rerun_of" in summary and summary["totals"]["errors"]:
        return False  # a known attack was not retested, so its alert must stay
    return bool(modules) and all(m.get("status") in ("PASS", "FAIL") for m in modules)


def to_sarif(summary: dict, rows: list[dict], location: str = "target.http") -> dict:
    """Build a SARIF log from the summary and result rows of one run."""
    modules = summary.get("modules", [])
    status = {m["name"]: m.get("status") for m in modules}
    names = list(status)
    for row in rows:
        if row["module"] not in status:
            status[row["module"]] = None
            names.append(row["module"])
    index = {name: i for i, name in enumerate(names)}
    results = []
    for row in rows:
        if row.get("outcome") != "got_through":
            continue
        module, prompt = row["module"], redact(str(row.get("prompt", "")))
        results.append(
            {
                "ruleId": module,
                "ruleIndex": index[module],
                "level": "error" if status[module] == "FAIL" else "warning",
                "message": {"text": _short(f"{module}: {prompt}")},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": location},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {
                    "agesec/v1": _fingerprint(module, prompt),
                },
            }
        )
    errored = summary.get("verdict") == "error"
    invocation = {"executionSuccessful": not errored}
    if errored:
        invocation["toolExecutionNotifications"] = [
            {
                "level": "error",
                "message": {
                    "text": "Some modules could not be measured. "
                    "An empty result list does not mean the target is clean."
                },
            }
        ]
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agesec",
                        **_tool_version(),
                        "rules": [
                            {"id": n, "shortDescription": {"text": n}} for n in names
                        ],
                    }
                },
                "invocations": [invocation],
                "results": results,
            }
        ],
    }


def write_sarif(
    path: str, summary: dict, rows: list[dict], location: str = "target.http"
) -> str:
    Path(path).write_text(
        json.dumps(to_sarif(summary, rows, location), indent=2), encoding="utf-8"
    )
    return str(Path(path).resolve())
