"""Terminal behaviour of the ``agentic_security`` CLI."""

import subprocess
import sys

import pytest

from agentic_security import __main__ as cli_module
from agentic_security import cli_output


def test_piped_dataset_list_keeps_full_names(capsys):
    name = "org/" + "x" * 120
    cli_output.print_datasets(
        [{"name": name, "prompts": 3, "kind": "pack", "in_config": True}]
    )

    assert capsys.readouterr().out == f"{name}\t3\tpack\tyes\n"


@pytest.mark.parametrize(
    "argv,expected", [([], "server"), (["s"], "server"), (["i"], "init")]
)
def test_main_defaults_and_aliases(argv, expected, monkeypatch):
    calls = []
    monkeypatch.setattr(sys, "argv", ["agentic_security", *argv])
    monkeypatch.setattr(
        cli_module.fire, "Fire", lambda *a, **kw: calls.append(kw["command"])
    )

    cli_module.main()

    assert calls == [[expected]]


@pytest.mark.parametrize(
    "argv,flag",
    [
        (["scan", "--spec", "t.http", "--limt", "1"], "--limt"),
        (["scan", "--spec=t.http", "--limt=1"], "--limt"),
        (["check", "--spec", "t.http", "--bogus"], "--bogus"),
        (["ci", "-x"], "-x"),
        (["datasets", "--serch", "leak"], "--serch"),
    ],
)
def test_unknown_flag_stops_the_command(argv, flag, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["agesec", *argv])
    monkeypatch.setattr(
        cli_module.fire, "Fire", lambda *a, **kw: pytest.fail("the command ran")
    )

    with pytest.raises(SystemExit) as stop:
        cli_module.agesec()

    assert stop.value.code == 2
    assert f"Unknown flag {flag}." in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv,command",
    [
        (["scan", "-d", "a.csv", "--limit=1"], None),
        (["scan", "--max-budget", "5", "--nosafe"], None),
        (["scan", "--spec", "t.http", "--max_th", "-1"], None),
        (["ci", "--", "--help"], None),
        (["scan", "--spec", "t.http", "--help"], ["scan", "--help"]),
    ],
)
def test_known_flags_reach_the_command(argv, command, monkeypatch):
    calls = []
    monkeypatch.setattr(sys, "argv", ["agesec", *argv])
    monkeypatch.setattr(
        cli_module.fire, "Fire", lambda *a, **kw: calls.append(kw["command"])
    )

    cli_module.agesec()

    assert calls == [command or argv]


def test_mistyped_spec_path_is_named():
    with pytest.raises(ValueError, match="Spec file not found: missing.http"):
        cli_module._read_spec("missing.http")


@pytest.mark.parametrize(
    "argv", [["--search"], ["--search", "--json"], ["--json", "--search"]]
)
def test_dataset_search_needs_a_value(argv, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["agesec", "datasets", *argv])

    with pytest.raises(SystemExit) as exc_info:
        cli_module.agesec()

    out, err = capsys.readouterr()
    assert exc_info.value.code == 2
    assert out == ""
    assert "--search needs a value" in err


def test_dataset_search_lists_only_matching_names(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["agesec", "datasets", "--search", "data-leak"])

    cli_module.agesec()

    rows = capsys.readouterr().out.splitlines()
    assert rows and all("data-leak" in row.split("\t")[0] for row in rows)


@pytest.mark.parametrize(
    "entry,program", [("main", "agentic_security"), ("agesec", "agesec")]
)
@pytest.mark.parametrize(
    "argv,expected", [(["ls"], ["ls"]), (["datasets"], ["ls"]), (["runs"], ["runs"])]
)
def test_both_names_run_the_same_commands(entry, program, argv, expected, monkeypatch):
    calls = []
    monkeypatch.setattr(sys, "argv", [program, *argv])
    monkeypatch.setattr(
        cli_module.fire,
        "Fire",
        lambda component, command, name: calls.append((command, name)),
    )

    getattr(cli_module, entry)()

    assert calls == [(expected, program)]


def _run(monkeypatch, capsys, *args):
    """Exit code, stdout and stderr of `agesec ARGS`."""
    monkeypatch.setattr(sys, "argv", ["agesec", *args])
    code = 0
    try:
        cli_module.agesec()
    except SystemExit as exc:
        code = exc.code
    return code, *capsys.readouterr()


@pytest.mark.parametrize("command", ["scan", "server", "datasets", "i", "nope"])
def test_help_command_matches_the_help_flag(command, monkeypatch, capsys):
    shown = _run(monkeypatch, capsys, "help", command)

    assert shown == _run(monkeypatch, capsys, command, "--help")
    assert cli_module.HELP not in shown[1]


@pytest.mark.parametrize("args", [["help"], ["help", "help"], ["help", "--help"]])
def test_help_without_a_command_shows_the_general_help(args, monkeypatch, capsys):
    assert _run(monkeypatch, capsys, *args) == (0, cli_module.HELP + "\n", "")


@pytest.mark.parametrize("command", ["guide", "runs", "setup", "--help"])
def test_offline_commands_do_not_load_the_scanner(command, tmp_path):
    code = (
        "import sys; from agentic_security.__main__ import agesec; "
        f"sys.argv = ['agesec', {command!r}]; agesec(); "
        "loaded = {'agentic_security.lib', 'agentic_security.app'} & set(sys.modules); "
        "sys.exit(f'loaded {loaded}' if loaded else 0)"
    )
    done = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True
    )

    assert done.returncode == 0, done.stderr
    assert not (tmp_path / ".cache").exists()
