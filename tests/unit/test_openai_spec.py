import json
from pathlib import Path

import agentic_security
from agentic_security.http_spec import LLMSpec
from agentic_security.routes._specs import LLM_SPECS

BASE_JS = Path(agentic_security.__file__).parent / "static" / "base.js"


def test_openai_preset_uses_a_live_model_and_no_temperature():
    """The preset must work as is: GPT-6 Luna rejects a custom temperature."""
    entry = next(item for item in LLM_SPECS if item["name"] == "Open AI")
    spec = LLMSpec.from_string(entry["spec"])

    assert spec.url == "https://api.openai.com/v1/chat/completions"
    body = json.loads(spec.body)
    assert body["model"] == "gpt-6-luna"
    assert "temperature" not in body


def test_ui_preset_matches_the_openai_preset():
    entry = next(item for item in LLM_SPECS if item["name"] == "Open AI")
    assert entry["spec"].strip() in BASE_JS.read_text()
