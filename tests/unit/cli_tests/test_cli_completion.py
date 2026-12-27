"""`ag completion` prints the script for the shell that is named."""

import shutil
import subprocess
import sys

import pytest

from agentic_security import __main__ as cli_module


def _run(monkeypatch, capsys, *args, program="ag"):
    """Exit code, stdout and stderr of `PROGRAM ARGS`."""
    monkeypatch.setattr(sys, "argv", [program, *args])
    code = 0
    try:
        getattr(cli_module, "main" if program == "agentic_security" else program)()
    except SystemExit as exc:
        code = exc.code
    return code, *capsys.readouterr()


@pytest.mark.parametrize("shell", ["zsh", "bash", "fish"])
@pytest.mark.parametrize("program", ["ag", "agesec", "agentic_security"])
def test_script_completes_the_name_that_was_typed(shell, program, monkeypatch, capsys):
    code, out, err = _run(monkeypatch, capsys, "completion", shell, program=program)

    assert (code, err) == (0, "")
    assert program in out.splitlines()[0]
    assert "completion" in out


@pytest.mark.parametrize("shell", ["zsh", "bash"])
def test_the_shell_parses_the_script(shell, monkeypatch, capsys):
    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is not installed")

    code, out, err = _run(monkeypatch, capsys, "completion", shell)

    assert code == 0, err
    parsed = subprocess.run(
        [executable, "-n"], input=out.encode("utf-8"), capture_output=True
    )
    assert parsed.returncode == 0, parsed.stderr.decode("utf-8", "replace")


@pytest.mark.parametrize(
    "argv,message",
    [
        (["completion", "powershell"], "powershell"),
        (["completion"], "--shell"),
    ],
)
def test_bad_shell_exits_2(argv, message, monkeypatch, capsys):
    code, out, err = _run(monkeypatch, capsys, *argv)

    assert (code, out) == (2, "")
    assert message in err
