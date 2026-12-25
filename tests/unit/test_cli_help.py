import sys

import pytest

from agentic_security.__main__ import agesec, main


@pytest.mark.parametrize(
    "argv",
    [
        ["agesec", "server", "-h"],
        ["agesec", "s", "-h"],
        ["agesec", "init", "-h"],
        ["agesec", "runs", "-h"],
    ],
)
def test_subcommand_short_help_prints_help(monkeypatch, capsys, argv):
    monkeypatch.setattr(sys, "argv", argv)
    try:
        agesec()
    except SystemExit as exc:
        assert exc.code in (0, None)
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert "SYNOPSIS" in output or "Usage:" in output


@pytest.mark.parametrize(
    ("argv", "expected_error"),
    [
        (["agesec", "server", "--host"], "--host needs a value."),
        (["agesec", "server", "--port"], "--port needs an integer."),
        (["agesec", "server", "--origin"], "--origin needs a value."),
    ],
)
def test_server_bare_value_flags_exit_2(monkeypatch, capsys, argv, expected_error):
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as exc_info:
        main("agesec")
    assert exc_info.value.code == 2
    assert expected_error in capsys.readouterr().err


@pytest.mark.parametrize("port", ["0", "-1", "65536", "70000"])
def test_server_out_of_range_port_exits_2(monkeypatch, capsys, port):
    called = False

    def fail_if_started(self):
        nonlocal called
        called = True
        raise AssertionError("uvicorn should not start for an invalid port")

    monkeypatch.setattr("uvicorn.Server.run", fail_if_started)
    monkeypatch.setattr("agentic_security.__main__.setup_cors", lambda *args: None)
    monkeypatch.setattr(sys, "argv", ["agesec", "server", "--port", port])
    with pytest.raises(SystemExit) as exc_info:
        main("agesec")
    assert exc_info.value.code == 2
    assert not called
    assert "port must be a number from 1 to 65535" in capsys.readouterr().err
