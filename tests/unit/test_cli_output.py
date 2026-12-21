"""Terminal behaviour of the ``agentic_security`` CLI."""

import json
import sys

import pytest

from agentic_security import __main__ as cli_module
from agentic_security import cli_output, lib
from agentic_security.primitives.models import ScanResult
from agentic_security_harness import cli as harness


def _line(rate):
    return ScanResult(
        module="m", tokens=0, cost=0, progress=0, prompt="p", failureRate=rate
    ).model_dump_json()


@pytest.mark.parametrize("rates,exit_code", [([100, 5], 0), ([0, 80], 1)])
def test_scan_exit_code_uses_the_final_rate(rates, exit_code, monkeypatch):
    async def stream(_):
        for rate in rates:
            yield _line(rate)

    monkeypatch.setattr(lib, "streaming_response_generator", stream)

    assert lib.SecurityScanner.scan_cli("spec") == exit_code


@pytest.mark.parametrize("json_lines", [True, False])
def test_scan_keeps_stdout_for_what_was_asked(json_lines, monkeypatch, capsys):
    async def stream(_):
        yield _line(0)

    monkeypatch.setattr(lib, "streaming_response_generator", stream)
    lib.SecurityScanner.scan_cli("spec", json_lines=json_lines)
    out, err = capsys.readouterr()

    if json_lines:
        assert [json.loads(line)["module"] for line in out.splitlines()] == ["m"]
        assert "PASS: 1 of 1 modules" in err
    else:
        assert "PASS: 1 of 1 modules" in out
        assert '"module"' not in out


def test_piped_dataset_list_keeps_full_names(capsys):
    name = "org/" + "x" * 120
    cli_output.print_datasets([{"dataset_name": name, "num_prompts": 3}], {name})

    assert capsys.readouterr().out == f"{name}\t3\t-\tyes\n"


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
    with pytest.raises(SystemExit, match="Spec file not found: missing.http"):
        cli_module._read_spec("missing.http")


@pytest.mark.parametrize(
    "program,argv,target,expected",
    [
        ("agesec", ["ls"], "harness", ["ls"]),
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
