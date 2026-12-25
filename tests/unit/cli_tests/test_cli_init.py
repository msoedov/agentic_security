import pytest

from agentic_security.__main__ import CLI
from agentic_security.lib import SecurityScanner

CUSTOM = '[general]\nllmSpec = "POST http://example.com"\n\n[secrets]\nMY_KEY = "abc"\n'


@pytest.fixture(autouse=True)
def _default_config_path(monkeypatch):
    # Other tests reassign SecurityScanner.default_path without restoring it.
    monkeypatch.setattr(SecurityScanner, "default_path", "agentic_security.toml")


def test_init_creates_config_in_fresh_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    CLI().init()
    assert "# General configuration" in (tmp_path / "agentic_security.toml").read_text()


def test_init_does_not_overwrite_existing_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "agentic_security.toml"
    path.write_text(CUSTOM)
    with pytest.raises(SystemExit) as exc:
        CLI().init()
    assert "already exists" in str(exc.value)
    assert path.read_text() == CUSTOM


def test_init_force_overwrites_existing_config(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "agentic_security.toml"
    path.write_text(CUSTOM)
    CLI().init(force=True)
    assert "MY_KEY" not in path.read_text()


@pytest.mark.parametrize("port", ["abc", True, 0, -1, 65536, 99999])
def test_init_rejects_a_port_the_server_cannot_use(tmp_path, monkeypatch, capsys, port):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as exc:
        CLI().init(port=port)
    assert exc.value.code == 2
    assert "port" in capsys.readouterr().err
    assert not (tmp_path / "agentic_security.toml").exists()


@pytest.mark.parametrize("port", [1, 8718, 65535])
def test_init_writes_a_valid_port(tmp_path, monkeypatch, port):
    monkeypatch.chdir(tmp_path)
    CLI().init(port=port)
    assert f"127.0.0.1:{port}" in (tmp_path / "agentic_security.toml").read_text()
