import os
import subprocess
import sys


def test_init_rejects_host_with_space(tmp_path):
    env = {**os.environ, "PYTHONPATH": os.getcwd()}
    result = subprocess.run(
        [sys.executable, "-m", "agentic_security", "init", "--host=my host"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env=env,
    )
    assert result.returncode == 2
    assert "not a valid host" in (result.stdout + result.stderr)
    assert not (tmp_path / ".agentic_security").exists()
