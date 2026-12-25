import pytest

from agentic_security import __main__ as cli_module
from agentic_security.__main__ import CLI


@pytest.mark.parametrize("command", ["scan", "check", "check_mcp"])
def test_bare_spec_needs_file_name(command, capsys):
    method = getattr(CLI(), command)
    with pytest.raises(SystemExit) as excinfo:
        method(spec=True)
    assert excinfo.value.code == 2
    assert "--spec needs a file name" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("kwargs", "flag"),
    [
        ({"o": True}, "-o"),
        ({"data": True}, "--data"),
        ({"sarif": True}, "--sarif"),
        ({"sarif_location": True}, "--sarif-location"),
    ],
)
def test_report_bare_file_flag_needs_a_file_name(
    kwargs, flag, monkeypatch, tmp_path, capsys
):
    # A bare flag must stop the command before the saved scan is loaded.
    def _load(run):
        raise AssertionError("report loaded a scan despite a bare file flag")

    monkeypatch.setattr(cli_module.scans, "load", _load)
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SystemExit) as excinfo:
        CLI().report(**kwargs)

    assert excinfo.value.code == 2
    assert f"{flag} needs a file name" in capsys.readouterr().err
    assert not (tmp_path / "True").exists()


@pytest.mark.parametrize(
    ("kwargs", "flag"),
    [
        ({"sarif": True}, "--sarif"),
        ({"sarif_location": True}, "--sarif-location"),
    ],
)
def test_scan_bare_file_flag_needs_a_file_name(kwargs, flag, capsys):
    # The missing spec would stop the scan later; the flag error comes first,
    # before anything is sent.
    with pytest.raises(SystemExit) as excinfo:
        CLI().scan(spec="missing.http", **kwargs)

    assert excinfo.value.code == 2
    assert f"{flag} needs a file name" in capsys.readouterr().err


def test_report_data_with_a_file_name_still_works(monkeypatch, tmp_path, capsys):
    summary = {"id": "run-1"}
    monkeypatch.setattr(cli_module.scans, "load", lambda run: (summary, []))
    monkeypatch.setattr(
        cli_module.scans, "write_data", lambda path, summary, rows: path
    )
    monkeypatch.chdir(tmp_path)

    CLI().report(data="out.json")

    assert '"data": "out.json"' in capsys.readouterr().out
