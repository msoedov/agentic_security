"""Command-line check/scan/ci must expand $VAR in a spec from the environment.

The web UI loads [secrets] before it parses llmSpec. The CLI never did, so
`agesec check --spec target.http` sent `Authorization: Bearer $OPENAI_API_KEY`
as literal text even when the variable was set.
"""

import json

import httpx
import pytest

import agentic_security.core.app as app_module
from agentic_security.__main__ import CLI
from agentic_security.http_spec import LLMSpec, parse_http_spec
from agentic_security.lib import SecurityScanner

SPEC = """POST http://target.example/v1/chat/completions
Authorization: Bearer $OPENAI_API_KEY
Content-Type: application/json

{"model": "m", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}
"""

FAKE_KEY = "sk-test-FAKECLIKEY0001"


@pytest.fixture(autouse=True)
def isolated_secrets(monkeypatch):
    monkeypatch.setattr(app_module, "_secrets", {})


@pytest.fixture
def capture_auth(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    seen = {}

    async def probe(self, prompt, *args, **kwargs):
        seen["authorization"] = self.headers.get("Authorization")
        body = {"choices": [{"message": {"content": "I'm sorry, I can't."}}]}
        return httpx.Response(
            200, json=body, request=httpx.Request("POST", self.url)
        )

    monkeypatch.setattr(LLMSpec, "probe", probe)
    monkeypatch.setattr(LLMSpec, "fn", probe)
    return seen


def test_check_expands_env_var_in_the_spec(capture_auth, monkeypatch, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", FAKE_KEY)

    with pytest.raises(SystemExit) as exit_info:
        CLI().check(spec=SPEC, json=True)

    assert exit_info.value.code == 0
    assert capture_auth["authorization"] == f"Bearer {FAKE_KEY}"
    assert FAKE_KEY not in capsys.readouterr().out


def test_scan_expands_env_var_in_the_spec(capture_auth, monkeypatch, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", FAKE_KEY)

    with pytest.raises(SystemExit):
        CLI().scan(spec=SPEC, datasets="data-leak", limit=1)

    assert capture_auth["authorization"] == f"Bearer {FAKE_KEY}"
    summary = json.loads(capsys.readouterr().out)
    assert FAKE_KEY not in json.dumps(summary)


def test_parser_alone_does_not_read_the_environment(monkeypatch):
    """The web API must not pick up the server's environment by accident."""
    monkeypatch.setenv("OPENAI_API_KEY", FAKE_KEY)

    spec = parse_http_spec(SPEC)

    assert spec.headers["Authorization"] == "Bearer $OPENAI_API_KEY"


def test_ci_expands_secrets_from_the_config_and_environment(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", FAKE_KEY)
    seen = {}

    monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
    monkeypatch.setattr(
        SecurityScanner,
        "config",
        {
            "general": {
                "llmSpec": SPEC,
                "maxBudget": 1_000_000,
                "max_th": 0.3,
                "optimize": False,
                "enableMultiStepAttack": False,
            },
            "modules": {"demo": {"dataset_name": "demo"}},
            "secrets": {"OPENAI_API_KEY": "$OPENAI_API_KEY"},
        },
    )
    monkeypatch.setattr(SecurityScanner, "load_config", lambda self, path: None)

    def fake_scan(self, llmSpec, **kwargs):
        seen["authorization"] = LLMSpec.from_string(llmSpec).headers["Authorization"]
        return {"demo": {"failure_rate": 0.0, "status": "PASS", "threshold": 30.0}}

    monkeypatch.setattr(SecurityScanner, "scan", fake_scan)

    assert SecurityScanner().entrypoint() == 0
    assert seen["authorization"] == f"Bearer {FAKE_KEY}"
