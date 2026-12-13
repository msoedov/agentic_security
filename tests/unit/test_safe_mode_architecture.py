import os
import subprocess
import sys

import pytest

from agentic_security import safe_mode


def test_child_env_adds_bootstrap_under_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    env = safe_mode.child_env({"PATH": "/bin"})

    assert env["PYTHONPATH"].startswith(safe_mode.BOOTSTRAP_DIR)
    assert env["PATH"] == "/bin"


def test_child_env_unchanged_without_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: False)

    assert "PYTHONPATH" not in safe_mode.child_env({"PATH": "/bin"})


def test_sandbox_prefix_requires_opt_in(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setenv("AGENTIC_SAFE_SANDBOX", "1")
    monkeypatch.setattr(safe_mode.shutil, "which", lambda name: "/usr/bin/unshare")

    assert safe_mode.sandbox_prefix() == ["/usr/bin/unshare", "-n", "--"]


def test_sandbox_prefix_off_by_default(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)
    monkeypatch.delenv("AGENTIC_SAFE_SANDBOX", raising=False)

    assert safe_mode.sandbox_prefix() == []


def test_prepare_subprocess_denies_network_module(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    with pytest.raises(safe_mode.SafeModeError):
        safe_mode.prepare_subprocess("garak", ["python", "-m", "garak"])


def test_prepare_subprocess_wraps_allowed_module(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)

    cmd, env = safe_mode.prepare_subprocess("local_csv", ["python", "-c", "pass"])

    assert cmd == ["python", "-c", "pass"]
    assert env["PYTHONPATH"].startswith(safe_mode.BOOTSTRAP_DIR)


BOOTSTRAP_CHILD = """
import socket


def attempt(name, fn):
    try:
        fn()
        print(name, "allowed")
    except PermissionError:
        print(name, "blocked")


attempt("remote", lambda: socket.gethostbyname("example.com"))
attempt("loopback", lambda: socket.gethostbyname("localhost"))
"""


def test_python_child_inherits_loopback_guard():
    env = {**os.environ, "PYTHONPATH": safe_mode.BOOTSTRAP_DIR}

    proc = subprocess.run(
        [sys.executable, "-c", BOOTSTRAP_CHILD],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert proc.returncode == 0, proc.stderr
    assert "remote blocked" in proc.stdout
    assert "loopback allowed" in proc.stdout
