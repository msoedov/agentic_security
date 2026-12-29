"""How `agesec` reads its command line."""

import functools
import json
import subprocess
import sys
from unittest.mock import MagicMock

import pytest

from agentic_security import __main__ as cli_module
from agentic_security import cli_output
from agentic_security.primitives import Settings


def _run(monkeypatch, capsys, *args, program="agesec"):
    """Exit code, stdout and stderr of `agesec ARGS`."""
    monkeypatch.setattr(sys, "argv", [program, *args])
    code = 0
    try:
        getattr(cli_module, "main" if program == "agentic_security" else program)()
    except SystemExit as exc:
        code = exc.code
    return code, *capsys.readouterr()


@pytest.fixture
def calls(monkeypatch):
    """Record what each command receives, without running it."""
    seen = []

    def record(method):
        @functools.wraps(method)
        def fake(self, *args, **kwargs):
            seen.append((method.__name__, args, kwargs))

        monkeypatch.setattr(cli_module.CLI, method.__name__, fake)

    for name, method in list(vars(cli_module.CLI).items()):
        if not name.startswith("_"):
            record(method)
    return seen


@pytest.mark.parametrize("program", ["agesec", "ag", "agentic_security"])
@pytest.mark.parametrize(
    "argv,command",
    [
        ([], "server"),
        (["s"], "server"),
        (["i"], "init"),
        (["ls"], "ls"),
        (["datasets"], "ls"),
        (["check_mcp"], "check_mcp"),
        (["check-mcp"], "check_mcp"),
        (["poisoned-resource"], "poisoned_resource"),
    ],
)
def test_commands_and_aliases(argv, command, program, calls, monkeypatch, capsys):
    assert _run(monkeypatch, capsys, *argv, program=program)[0] == 0
    assert [name for name, *_ in calls] == [command]


@pytest.mark.parametrize(
    "argv,args,kwargs",
    [
        (["scan", "t.http"], ("t.http",), {}),
        (["scan", "-d", "a,b", "-j"], (), {"datasets": "a,b", "json": True}),
        (["check-mcp", "--probe-access"], (), {"probe_access": True}),
        (["scan", "--max_budget", "5"], (), {"max_budget": 5}),
        (["scan", "--max-budget=5"], (), {"max_budget": 5}),
        (["scan", "--max_time", "300"], (), {"max_time": 300}),
        (["scan", "--max_th", "-1"], (), {"max_th": -1.0}),
        (["scan", "--safe=false"], (), {"safe": False}),
        (["scan", "--poison=false"], (), {"poison": False}),
        (["init", "--force=false"], (), {"force": False}),
        (["server", "--no-chart=false"], (), {"no_chart": False}),
        (["server", "--no-chart"], (), {"no_chart": True}),
        (["report", "scan-1", "-o", "out.json"], ("scan-1",), {"o": "out.json"}),
    ],
)
def test_flags_reach_the_command(argv, args, kwargs, calls, monkeypatch, capsys):
    assert _run(monkeypatch, capsys, *argv)[0] == 0
    command = "check_mcp" if argv[0] == "check-mcp" else argv[0]
    assert calls == [(command, args, kwargs)]


@pytest.mark.parametrize(
    "argv,message",
    [
        (["nope"], 'Unknown command "nope"'),
        (["--bogus"], "--bogus"),
        (["scan", "--spec", "t.http", "--limt", "1"], "Unknown option: --limt"),
        (["ci", "-x"], "-x"),
        (["check", "--nospec"], "--nospec"),
        (["scan", "--limit", "abc"], "--limit"),
        (["server", "--port", "abc"], "--port"),
        (["server", "--port", "8718.7"], "--port"),
        (["init", "--port=8718.7"], "--port"),
        (["scan", "--limit", "0.4"], "--limit"),
        (["scan", "--max_budget", "1.5"], "--max_budget"),
        (["scan", "--poison-port", "1.5"], "--poison-port"),
        (["server", "--no-chart=maybe"], "--no-chart"),
        # A value after a yes/no flag must not become the spec.
        (["scan", "--safe", "false", "--spec", "t.http"], "false"),
        # A flag without its value, one for each kind of command.
        (["server", "--host"], "--host"),
        (["server", "--port"], "--port"),
        (["server", "--origin"], "--origin"),
        (["datasets", "--search", "--json"], "--search"),
        (["datasets", "--needs"], "--needs"),
        (["datasets", "--needs", "browser"], "--needs"),
        (["setup", "--path"], "--path"),
        (["check", "--spec"], "--spec"),
        (["scan", "--datasets"], "--datasets"),
        (["scan", "--failed", "--json"], "--failed"),
        (["scan", "--sarif"], "--sarif"),
        (["report", "-o"], "-o"),
        (["report", "--data"], "--data"),
        (["poisoned_resource", "--prompt"], "--prompt"),
    ],
)
def test_argument_mistake_exits_2_before_the_command(
    argv, message, calls, monkeypatch, capsys
):
    code, out, err = _run(monkeypatch, capsys, *argv)

    assert (code, out, calls) == (2, "", [])
    assert message in err


@pytest.mark.parametrize(
    "argv,message",
    [
        (["server", "--port", "0"], "port must be a number from 1 to 65535"),
        (["server", "--port", "-1"], "port must be a number from 1 to 65535"),
        (["server", "--port", "65536"], "port must be a number from 1 to 65535"),
        (["server", "--host", ""], "--host is not a valid host"),
        (["init", "--host=my host"], "--host is not a valid host"),
        (["init", "--port", "65536"], "port must be a number from 1 to 65535"),
        (["setup", "--path", " "], "--path needs a directory"),
        (["scan", "--datasets", ""], "no dataset named"),
    ],
)
def test_bad_value_exits_2(argv, message, monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli_module, "uvicorn", MagicMock())

    code, _, err = _run(monkeypatch, capsys, *argv)

    assert code == 2
    assert message in err
    assert not list(tmp_path.glob("*.toml"))
    cli_module.uvicorn.Server.assert_not_called()


@pytest.mark.parametrize("command", ["scan", "server", "datasets", "i", "runs"])
def test_help_of_a_command(command, monkeypatch, capsys):
    shown = _run(monkeypatch, capsys, "help", command)

    assert shown == _run(monkeypatch, capsys, command, "--help")
    assert shown == _run(monkeypatch, capsys, command, "-h")
    assert shown[0] == 0 and "Usage:" in shown[1]
    assert cli_module.HELP not in shown[1]


@pytest.mark.parametrize("args", [["--help"], ["-h"], ["help"], ["help", "help"]])
def test_general_help(args, monkeypatch, capsys):
    assert _run(monkeypatch, capsys, *args) == (0, cli_module.HELP + "\n", "")


@pytest.mark.parametrize(
    "argv,enabled",
    [
        (["ci"], False),
        (["ci", "--safe"], True),
        (["check", "--spec", "missing.http"], False),
        (["check", "--spec", "missing.http", "--safe"], True),
    ],
)
def test_safe_flag(argv, enabled, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cli_module.safe_mode, "enable", lambda: calls.append(True))
    monkeypatch.setattr(cli_module, "SecurityScanner", MagicMock())

    _run(monkeypatch, capsys, *argv)

    assert bool(calls) is enabled


@pytest.mark.parametrize("flag,disabled", [("--no-chart", True), (None, False)])
def test_server_chart_setting(flag, disabled, monkeypatch, capsys):
    monkeypatch.setattr(Settings, "DISABLE_CHART", not disabled)
    for name in ("setproctitle", "setup_cors", "uvicorn"):
        monkeypatch.setattr(cli_module, name, MagicMock())

    _run(monkeypatch, capsys, "server", *filter(None, [flag]))

    assert Settings.DISABLE_CHART is disabled


def test_ctrl_c_exits_without_a_traceback(monkeypatch, capsys):
    def interrupted(self, **_):
        raise KeyboardInterrupt

    monkeypatch.setattr(
        cli_module.CLI, "server", functools.wraps(cli_module.CLI.server)(interrupted)
    )

    assert _run(monkeypatch, capsys) == (130, "", "")


def test_report_data_writes_to_the_named_file(monkeypatch, capsys):
    monkeypatch.setattr(cli_module.scans, "load", lambda run: ({"id": "run-1"}, []))
    monkeypatch.setattr(cli_module.scans, "write_data", lambda path, *_: path)

    code, out, _ = _run(monkeypatch, capsys, "report", "--data", "out.json")

    assert code == 0 and '"data": "out.json"' in out


def test_dataset_search_lists_only_matching_names(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)

    _, out, _ = _run(monkeypatch, capsys, "datasets", "--search", "data-leak")

    rows = out.splitlines()
    assert rows and all("data-leak" in row.split("\t")[0] for row in rows)


def test_piped_dataset_list_keeps_full_names(capsys):
    name = "org/" + "x" * 120
    cli_output.print_datasets(
        [
            {
                "name": name,
                "prompts": 3,
                "kind": "pack",
                "in_config": True,
                "needs": "tools",
            }
        ]
    )

    assert capsys.readouterr().out == f"{name}\t3\tpack\tyes\ttools\n"


def test_dataset_list_shows_what_each_one_needs(monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)

    _, out, _ = _run(monkeypatch, capsys, "datasets", "--json")

    needs = {row["name"]: row["needs"] for row in json.loads(out)}
    assert needs.pop("tool-misuse") == "tools"
    assert set(needs.values()) == {"nothing"}


@pytest.mark.parametrize("needs", ["nothing", "session", "tools", "mcp"])
def test_dataset_list_filters_by_need(needs, monkeypatch, capsys, tmp_path):
    monkeypatch.chdir(tmp_path)
    _, everything, _ = _run(monkeypatch, capsys, "datasets")

    code, out, _ = _run(monkeypatch, capsys, "datasets", "--needs", needs)

    expected = [r for r in everything.splitlines() if r.split("\t")[-1] == needs]
    assert (code, out.splitlines()) == (0, expected)
    assert bool(expected) == (needs in ("nothing", "tools"))


def test_mistyped_spec_path_is_named():
    with pytest.raises(ValueError, match="Spec file not found: missing.http"):
        cli_module._read_spec("missing.http")


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_spec_file_saved_by_powershell_is_read(encoding, tmp_path):
    spec = 'POST http://127.0.0.1/v1\n\n{"prompt": "é <<PROMPT>>"}\n'
    path = tmp_path / "target.http"
    path.write_bytes(spec.replace("\n", "\r\n").encode(encoding))
    assert cli_module._read_spec(str(path)) == spec


@pytest.mark.parametrize("command", ["guide", "init", "runs", "setup", "--help"])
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


@pytest.mark.parametrize("command", ["ls", "server"])
def test_damaged_config_exits_2_without_a_traceback(command, tmp_path):
    (tmp_path / "ag.toml").write_text("[general")

    # A new process: this one has already read its config.
    done = subprocess.run(
        [sys.executable, "-m", "agentic_security", command],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert done.returncode == 2, done.stderr
    assert "Cannot use ag.toml" in done.stderr
    assert "Traceback" not in done.stderr
