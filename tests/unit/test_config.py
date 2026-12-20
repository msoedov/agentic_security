"""Reading a setting must not write ``agentic_security.toml``."""

import pytest

from agentic_security import config


@pytest.fixture
def empty_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config.SettingsMixin, "config", {})
    config.settings_var.cache_clear()
    config.get_config.cache_clear()
    yield tmp_path
    config.settings_var.cache_clear()
    config.get_config.cache_clear()


def test_settings_var_uses_the_default_without_a_config_file(empty_dir):
    assert config.settings_var("network.retry", 3) == 3
    assert not (empty_dir / "agentic_security.toml").exists()


def test_settings_var_reads_the_local_config_file(empty_dir):
    (empty_dir / "agentic_security.toml").write_text("[network]\nretry = 7\n")

    assert config.settings_var("network.retry", 3) == 7
