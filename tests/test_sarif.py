import json
from pathlib import Path
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version

from agentic_security.toolkit import sarif, scans
from agentic_security.toolkit.sarif import all_measured, to_sarif, write_sarif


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


def test_driver_has_the_installed_version():
    summary, rows = _summary({"m": _counts(1, 0, 1, 0)}, [_row("m", "p", "refused")])
    driver = to_sarif(summary, rows)["runs"][0]["tool"]["driver"]
    assert driver["version"] == version("agentic_security")


def test_driver_has_no_version_when_the_package_is_not_installed(monkeypatch):
    def not_installed(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr(sarif, "version", not_installed)
    summary, rows = _summary({"m": _counts(1, 0, 1, 0)}, [_row("m", "p", "refused")])
    driver = to_sarif(summary, rows)["runs"][0]["tool"]["driver"]
    assert driver["name"] == "agesec"
    assert "version" not in driver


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
    run = json.loads(Path(path).read_text(encoding="utf-8"))["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False


def test_sarif_does_not_load_the_scanner():
    code = (
        "import sys, agentic_security.toolkit.sarif; "
        "sys.exit('agentic_security.lib' in sys.modules)"
    )
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_all_measured():
    assert all_measured({"modules": [{"status": "PASS"}, {"status": "FAIL"}]})
    assert not all_measured({"modules": [{"status": "FAIL"}, {"status": "ERROR"}]})
    assert not all_measured({"modules": []})
