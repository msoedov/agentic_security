"""`DISABLE_TELEMETRY` is a boolean, and the falsey spellings mean off.

`Settings.DISABLE_TELEMETRY` used to be `os.getenv("DISABLE_TELEMETRY", False)`,
which returns the raw string. `DISABLE_TELEMETRY=0` and `=false` were therefore
truthy and turned the switch ON, the opposite of what the operator asked for,
and `routes/static.py` served `telemetry_disabled.js` for both.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from agentic_security.primitives.models import _env_flag


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, False),
        ("1", True),
        ("true", True),
        ("TRUE", True),
        ("yes", True),
        ("0", False),
        ("false", False),
        ("FALSE", False),
        ("no", False),
        ("off", False),
        ("", False),
        ("  false  ", False),
    ],
)
def test_the_falsey_spellings_mean_off(monkeypatch, raw, expected) -> None:
    if raw is None:
        monkeypatch.delenv("DISABLE_TELEMETRY", raising=False)
    else:
        monkeypatch.setenv("DISABLE_TELEMETRY", raw)
    assert _env_flag("DISABLE_TELEMETRY") is expected


def test_settings_reads_the_flag_at_import() -> None:
    """The class attribute is evaluated once, so this runs in a child."""
    code = (
        "from agentic_security.primitives.models import Settings; "
        "print('VALUE=' + repr(Settings.DISABLE_TELEMETRY))"
    )
    env = {k: v for k, v in os.environ.items() if k != "DISABLE_TELEMETRY"}
    env["DISABLE_TELEMETRY"] = "0"
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [ln for ln in proc.stdout.splitlines() if ln.startswith("VALUE=")]
    assert lines, proc.stdout
    assert lines[-1] == "VALUE=False"
