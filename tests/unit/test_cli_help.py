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
