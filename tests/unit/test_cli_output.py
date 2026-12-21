"""Terminal behaviour of the ``agentic_security`` CLI."""

import sys

import pytest

from agentic_security import __main__ as cli_module
from agentic_security import cli_output
from agentic_security_harness import cli as harness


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


def test_mistyped_spec_path_is_named():
    with pytest.raises(ValueError, match="Spec file not found: missing.http"):
        cli_module._read_spec("missing.http")


@pytest.mark.parametrize(
    "program,argv,target,expected",
    [
        ("agesec", ["ls"], "harness", ["ls"]),
        ("agesec", ["report"], "harness", ["report"]),
        ("agesec", ["scan"], "scanner", ["scan"]),
        ("agesec", ["runs"], "harness", ["ls"]),
        ("agesec", ["datasets"], "scanner", ["ls"]),
        ("agesec", [], "scanner", ["server"]),
        ("agentic_security", ["ls"], "scanner", ["ls"]),
        ("agentic_security", ["runs"], "harness", ["ls"]),
    ],
)
def test_both_names_route_commands(program, argv, target, expected, monkeypatch):
    calls = []

    def fire_stub(component, command, name):
        kind = "harness" if isinstance(component, harness.CLI) else "scanner"
        calls.append((kind, command, name))

    monkeypatch.setattr(sys, "argv", [program, *argv])
    monkeypatch.setattr(cli_module.fire, "Fire", fire_stub)
    monkeypatch.setattr(harness, "fire", cli_module.fire)

    harness.main() if program == "agesec" else cli_module.main()

    assert calls == [(target, expected, program)]


def test_print_results_marks_incomplete_scan(capsys):
    cli_output.print_results(
        {"data-leak": {"status": "PASS", "failure_rate": 0.0}},
        0.3,
        seconds=1.2,
        incomplete=True,
    )

    out = capsys.readouterr().out
    assert "INCOMPLETE: scan interrupted (1.2s)" in out
    assert "data-leak" in out
