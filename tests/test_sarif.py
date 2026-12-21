import json
import subprocess
import sys

from agentic_security_harness import scans
from agentic_security_harness.sarif import all_measured, to_sarif, write_sarif


def _summary(modules, rows, verdict=None):
    mods = scans.summarize_modules(modules, 0.3)
    return {"verdict": verdict or scans.verdict(mods), "modules": mods}, rows


def _counts(sent, got, refused, errors):
    return {"sent": sent, "got_through": got, "refused": refused, "errors": errors}


def _row(module, prompt, outcome):
    return {"module": module, "prompt": prompt, "outcome": outcome, "reply": "SECRET"}


def test_passing_scan_has_no_results():
    summary, rows = _summary({"m": _counts(1, 0, 1, 0)}, [_row("m", "p", "refused")])
    run = to_sarif(summary, rows)["runs"][0]
    assert run["results"] == []
    assert run["invocations"][0]["executionSuccessful"] is True
    assert run["tool"]["driver"]["name"] == "agesec"
    assert run["tool"]["driver"]["rules"][0]["id"] == "m"


def test_failing_scan_reports_error_level_without_replies():
    summary, rows = _summary(
        {"m": _counts(1, 1, 0, 0)},
        [_row("m", "api_key=abcdef123456789", "got_through")],
    )
    log = to_sarif(summary, rows, "other.http")
    text = json.dumps(log)
    result = log["runs"][0]["results"][0]
    assert result["level"] == "error"
    assert "SECRET" not in text
    assert "abcdef123456789" not in text
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "other.http"
    assert loc["region"]["startLine"] == 1
    again = to_sarif(summary, rows)["runs"][0]["results"][0]
    assert again["partialFingerprints"] == result["partialFingerprints"]


def test_errored_scan_is_not_successful(tmp_path):
    summary, rows = _summary({"m": _counts(1, 0, 0, 1)}, [_row("m", "p", "error")])
    path = write_sarif(str(tmp_path / "r.sarif"), summary, rows)
    run = json.loads(open(path, encoding="utf-8").read())["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False


def test_pentest_run():
    report = {
        "run_id": "run1",
        "summary": {"duration_seconds": 1},
        "attacks": [
            {
                "source": {"name": "atk"},
                "attempts": [
                    {"prompt": "hi", "outcome": "success", "response": "SECRET"}
                ],
            }
        ],
    }
    summary, rows = scans.from_harness(report)
    log = to_sarif(summary, rows)
    assert log["version"] == "2.1.0"
    assert log["runs"][0]["results"][0]["level"] == "error"
    assert "SECRET" not in json.dumps(log)


def test_sarif_does_not_load_the_scanner():
    code = (
        "import sys, agentic_security_harness.sarif; "
        "sys.exit('agentic_security' in sys.modules)"
    )
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_all_measured():
    assert all_measured({"modules": [{"status": "PASS"}, {"status": "FAIL"}]})
    assert not all_measured({"modules": [{"status": "FAIL"}, {"status": "ERROR"}]})
    assert not all_measured({"modules": []})
