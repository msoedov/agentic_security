import os
import subprocess
import sys


def test_bare_datasets_needs_a_value():
    env = {**os.environ, "PYTHONPATH": "."}
    result = subprocess.run(
        [sys.executable, "-m", "agentic_security", "scan", "--datasets"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 2
    assert "--datasets needs a value" in (result.stdout + result.stderr)
