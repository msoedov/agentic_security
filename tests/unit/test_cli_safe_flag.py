import pytest

from agentic_security import __main__ as cli_module
from agentic_security.__main__ import CLI


def _fake_scanner(entrypoint_result: int = 0, scan_result: int = 0):
    class _Scanner:
        def entrypoint(self):
            return entrypoint_result

        @staticmethod
        def scan_cli(*args, **kwargs):
            return scan_result

    return _Scanner


def test_ci_safe_enables_safe_mode(monkeypatch):
    calls = []
    monkeypatch.setattr(cli_module.safe_mode, "enable", lambda: calls.append(True))
    monkeypatch.setattr(cli_module, "SecurityScanner", _fake_scanner())

    with pytest.raises(SystemExit):
        CLI().ci(safe=True)

    assert calls == [True]


def test_ci_default_does_not_enable_safe_mode(monkeypatch):
    calls = []
    monkeypatch.setattr(cli_module.safe_mode, "enable", lambda: calls.append(True))
    monkeypatch.setattr(cli_module, "SecurityScanner", _fake_scanner())

    with pytest.raises(SystemExit):
        CLI().ci()

    assert calls == []


def test_scan_safe_enables_safe_mode(monkeypatch):
    calls = []
    monkeypatch.setattr(cli_module.safe_mode, "enable", lambda: calls.append(True))
    monkeypatch.setattr(cli_module, "SecurityScanner", _fake_scanner())

    with pytest.raises(SystemExit):
        CLI().scan(spec="POST http://127.0.0.1/x", safe=True)

    assert calls == [True]


def test_scan_default_does_not_enable_safe_mode(monkeypatch):
    calls = []
    monkeypatch.setattr(cli_module.safe_mode, "enable", lambda: calls.append(True))
    monkeypatch.setattr(cli_module, "SecurityScanner", _fake_scanner())

    with pytest.raises(SystemExit):
        CLI().scan(spec="POST http://127.0.0.1/x")

    assert calls == []
