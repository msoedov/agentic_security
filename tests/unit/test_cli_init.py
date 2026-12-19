import pytest

from agentic_security.__main__ import CLI

CUSTOM = '[general]\nllmSpec = "POST http://example.com"\n\n[secrets]\nMY_KEY = "abc"\n'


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
