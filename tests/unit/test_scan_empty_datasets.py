import os
import subprocess
import sys


def test_empty_datasets_names_the_problem():
    env = {**os.environ, "PYTHONPATH": "."}
    result = subprocess.run(
        [sys.executable, "-m", "agentic_security", "scan", "--datasets", ""],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 2
    assert "no dataset named" in (result.stdout + result.stderr)
