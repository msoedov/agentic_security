import pytest

import agentic_security.core.app as app_module
from agentic_security import safe_mode
from agentic_security.http_spec import InvalidHTTPSpecError, parse_http_spec

SPEC = """POST http://127.0.0.1:8718/v1/eval/chat/completions
Authorization: Bearer $OPENAI_API_KEY
Content-Type: application/json

{"prompt": "<<PROMPT>>"}
"""


def test_unset_secret_fails_loudly_in_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)
    monkeypatch.setattr(app_module, "get_secrets", lambda: {"OPENAI_API_KEY": ""})

    with pytest.raises(InvalidHTTPSpecError) as excinfo:
        parse_http_spec(SPEC)

    message = str(excinfo.value)
    assert "safe mode" in message
    assert "OPENAI_API_KEY" in message


def test_set_secret_parses_in_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)
    monkeypatch.setattr(
        app_module, "get_secrets", lambda: {"OPENAI_API_KEY": "sk-test"}
    )

    spec = parse_http_spec(SPEC)

    assert spec is not None


def test_unset_secret_still_parses_without_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: False)
    monkeypatch.setattr(app_module, "get_secrets", lambda: {"OPENAI_API_KEY": ""})

    spec = parse_http_spec(SPEC)

    assert spec is not None


def test_dollar_prefixed_secret_key_parses_in_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)
    monkeypatch.setattr(
        app_module, "get_secrets", lambda: {"$OPENAI_API_KEY": "sk-test-FAKE123456"}
    )

    spec = parse_http_spec(SPEC)

    assert spec.headers["Authorization"] == "Bearer sk-test-FAKE123456"


def test_non_string_secret_fails_loudly_in_safe_mode(monkeypatch):
    monkeypatch.setattr(safe_mode, "is_enabled", lambda: True)
    monkeypatch.setattr(app_module, "get_secrets", lambda: {"OPENAI_API_KEY": 123})

    with pytest.raises(InvalidHTTPSpecError) as excinfo:
        parse_http_spec(SPEC)

    message = str(excinfo.value)
    assert "safe mode" in message
    assert "OPENAI_API_KEY" in message
