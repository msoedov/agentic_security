"""agentic_security/routes/_specs.py is the only source of target presets.

base.js used to carry its own copy of every preset (LLM_SPECS/LLM_CONFIGS),
and the two had drifted (issue #752: the TrustedRouter logo differed between
them). base.js no longer defines them; main.js fetches GET /v1/llm-specs
instead.
"""

from pathlib import Path

from fastapi.testclient import TestClient

import agentic_security
from agentic_security.app import app
from agentic_security.routes._specs import LLM_SPECS

STATIC = Path(agentic_security.__file__).parent / "static"
BASE_JS = (STATIC / "base.js").read_text()
MAIN_JS = (STATIC / "main.js").read_text()


def test_llm_specs_route_serves_what_the_ui_tiles_need():
    response = TestClient(app).get("/v1/llm-specs")

    assert response.status_code == 200
    body = response.json()
    assert len(body) == len(LLM_SPECS)
    assert body[1]["name"] == "Open AI"
    assert "${SELF_URL}" in body[0]["spec"]  # the browser fills this in


def test_base_js_no_longer_defines_the_presets():
    assert "LLM_SPECS" not in BASE_JS
    assert "LLM_CONFIGS" not in BASE_JS
    # The helpers base.js still owns must survive the cleanup.
    assert "function has_image(spec)" in BASE_JS
    assert "function has_files(spec)" in BASE_JS


def test_main_js_loads_presets_from_the_llm_specs_route():
    assert "/v1/llm-specs" in MAIN_JS
    # Every place main.js used to read the preset list straight from the
    # removed base.js globals must read it from the fetched list instead.
    assert "LLM_SPECS" not in MAIN_JS
    assert "LLM_CONFIGS" not in MAIN_JS


def test_main_js_substitutes_the_self_url_placeholder():
    # _specs.py ships the literal text "${SELF_URL}" (it is a plain Python
    # string, not an f-string); the browser must fill it in itself, since
    # only the browser knows its own page URL.
    assert (
        "replaceAll('${SELF_URL}'" in MAIN_JS or 'replaceAll("${SELF_URL}"' in MAIN_JS
    )


def test_every_preset_has_a_name_and_logo_for_the_ui_tile():
    """What GET /v1/llm-specs serves must still be enough to render a tile."""
    for entry in LLM_SPECS:
        assert isinstance(entry.get("name"), str) and entry["name"]
        assert isinstance(entry.get("logo"), str) and entry["logo"]
