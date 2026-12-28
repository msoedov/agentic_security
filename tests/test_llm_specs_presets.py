from pathlib import Path

import agentic_security
from agentic_security.routes._specs import LLM_SPECS


def test_every_preset_has_spec_name_and_logo():
    assert LLM_SPECS
    for preset in LLM_SPECS:
        assert preset["spec"].strip()
        assert preset["name"]
        assert preset["logo"]


def test_base_js_has_no_preset_copy():
    static = Path(agentic_security.__file__).parent / "static"
    base_js = (static / "base.js").read_text()
    assert "LLM_SPECS" not in base_js
    assert "LLM_CONFIGS" not in base_js
    assert "/v1/llm-specs" in (static / "main.js").read_text()
