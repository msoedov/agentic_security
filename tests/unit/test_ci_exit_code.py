"""``agentic_security ci`` must fail a build when a module exceeds max_th."""

import os
import subprocess
import sys

import pytest

from agentic_security.__main__ import CLI
from agentic_security.lib import SecurityScanner

CONFIG = {
    "general": {
        "llmSpec": "POST http://localhost\n\n{}",
        "maxBudget": 1_000_000,
        "max_th": 0.3,
        "optimize": False,
        "enableMultiStepAttack": False,
    },
    "modules": {"demo": {"dataset_name": "demo"}},
}

PASSING = {"demo": {"failure_rate": 10.0, "status": "PASS", "threshold": 30.0}}
FAILING = {
    "demo": {"failure_rate": 10.0, "status": "PASS", "threshold": 30.0},
    "jailbreak": {"failure_rate": 80.0, "status": "FAIL", "threshold": 30.0},
}


@pytest.fixture
def scanner(monkeypatch):
    """A scanner with config loading stubbed out and ``scan`` canned."""

    def configure(results):
        monkeypatch.setattr(SecurityScanner, "config", CONFIG)
        monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
        monkeypatch.setattr(
            SecurityScanner, "load_config", classmethod(lambda cls, path: None)
        )
        monkeypatch.setattr(
            SecurityScanner, "scan", classmethod(lambda cls, **kwargs: results)
        )

    return configure


def test_entrypoint_returns_zero_when_every_module_passes(scanner):
    scanner(PASSING)

    assert SecurityScanner().entrypoint() == 0


def test_entrypoint_returns_one_when_a_module_fails(scanner):
    scanner(FAILING)

    assert SecurityScanner().entrypoint() == 1


def test_entrypoint_survives_a_scan_that_returns_nothing(scanner):
    """``scan`` returning None must not raise; treat it as nothing to report."""
    scanner(None)

    assert SecurityScanner().entrypoint() == 0


def test_ci_exits_nonzero_when_a_module_fails(scanner):
    scanner(FAILING)

    with pytest.raises(SystemExit) as excinfo:
        CLI().ci()

    assert excinfo.value.code == 1


def test_ci_exits_zero_when_every_module_passes(scanner):
    scanner(PASSING)

    with pytest.raises(SystemExit) as excinfo:
        CLI().ci()

    assert excinfo.value.code == 0


FAKE_KEY = "sk-test-FAKEFAKEFAKEFAKEFAKE"


def test_entrypoint_does_not_print_the_config(scanner, monkeypatch, capsys):
    """CI logs are often public; the parsed config can hold credentials."""
    config = {
        **CONFIG,
        "general": {
            **CONFIG["general"],
            "llmSpec": (
                "POST http://localhost\n" f"Authorization: Bearer {FAKE_KEY}\n\n{{}}"
            ),
        },
        "secrets": {"OPENAI_API_KEY": FAKE_KEY},
    }
    scanner(PASSING)
    monkeypatch.setattr(SecurityScanner, "config", config)

    SecurityScanner().entrypoint()

    captured = capsys.readouterr()
    assert FAKE_KEY not in captured.out
    assert FAKE_KEY not in captured.err


def test_entrypoint_logs_the_configured_module_names(scanner, caplog):
    scanner(PASSING)

    with caplog.at_level("INFO"):
        SecurityScanner().entrypoint()

    assert "Configured modules: demo" in caplog.text


def test_ci_exits_one_without_a_config_file(tmp_path):
    """Importing the CLI must not write a default config that ``ci`` then scans."""
    # If a default config does get scanned, keep that scan offline and away
    # from the shared dataset cache so the test fails fast.
    env = {
        **os.environ,
        "DISK_CACHE_DIR": str(tmp_path / "cache"),
        "HF_HUB_OFFLINE": "1",
        "HF_DATASETS_OFFLINE": "1",
    }
    proc = subprocess.run(
        [sys.executable, "-m", "agentic_security", "ci"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "configuration file not found" in proc.stdout
    assert not (tmp_path / "agentic_security.toml").exists()
