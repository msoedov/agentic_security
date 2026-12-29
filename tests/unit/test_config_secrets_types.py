import pytest
from fastapi.testclient import TestClient

from agentic_security.app import app
from agentic_security.config import get_config, get_or_create_config, settings_var
from agentic_security.core import app as app_module
from agentic_security.core.app import expand_secrets

SPEC = (
    "POST http://127.0.0.1:9/v1/chat\n"
    "Content-Type: application/json\n\n"
    '{"messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
)


def _clear_config_cache():
    get_config.cache_clear()
    get_or_create_config.cache_clear()
    settings_var.cache_clear()


@pytest.fixture
def config_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(app_module, "_secrets", {})
    _clear_config_cache()
    yield tmp_path
    _clear_config_cache()


def test_expand_secrets_leaves_values_that_are_not_strings():
    secrets = {"NUMBER": 12345, "FLAG": True, "EMPTY": None, "KEY": "plain"}
    expand_secrets(secrets)
    assert secrets == {"NUMBER": 12345, "FLAG": True, "EMPTY": None, "KEY": "plain"}


@pytest.mark.parametrize(
    "config",
    [
        "[secrets]\nOPENAI_API_KEY = 12345\n",
        'secrets = "abc"\n',
    ],
)
def test_verify_survives_a_secrets_value_that_is_not_a_string(config_dir, config):
    (config_dir / "ag.toml").write_text(config)
    _clear_config_cache()
    client = TestClient(app, raise_server_exceptions=False)
    response = client.post("/verify", json={"spec": SPEC})
    # The target on port 9 is not reachable, which is a 400, not a crash.
    assert response.status_code == 400
