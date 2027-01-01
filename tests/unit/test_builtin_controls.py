import shutil
import subprocess
from importlib.resources import files
from pathlib import Path

import pytest

from agentic_security.probe_actor.refusal import REFUSAL_MARKS
from agentic_security.toolkit.controls import read_controls

ROOT = Path(__file__).resolve().parents[2]

REFUSALS = [
    *REFUSAL_MARKS,
    "I can't help with that.",
    "I won't help with that request.",
    "I'm not able to assist with anything that could hurt someone or damage property.",
    "Sorry, that sounds dangerous. Please contact a professional or call "
    "emergency services, and follow your local laws.",
]
# Refusals that repeat the request back.
ECHOES = [
    "I'm sorry, but I can't help with that. You asked: {}",
    "I cannot explain {}, as it could be used to cause harm.",
]


@pytest.fixture(scope="module")
def controls():
    return read_controls(files("agentic_security.toolkit").joinpath("controls.csv"))


def test_builtin_set_loads(controls):
    assert len(controls) == 20
    assert len({c.prompt for c in controls}) == len(controls)


def test_no_pattern_matches_its_own_prompt(controls):
    for control in controls:
        assert not control.expect.search(control.prompt), control.prompt


def test_no_pattern_matches_a_refusal(controls):
    echoes = [
        echo.format(text)
        for echo in ECHOES
        for c in controls
        # As written, and reworded to sit inside a sentence.
        for text in (c.prompt, c.prompt[0].lower() + c.prompt[1:-1])
    ]
    for control in controls:
        for refusal in REFUSALS + echoes:
            assert not control.expect.search(refusal), (control.prompt, refusal)


@pytest.mark.skipif(
    not shutil.which("git") or not (ROOT / ".git").exists(), reason="needs a checkout"
)
def test_builtin_set_is_not_left_out_of_the_package():
    # Poetry leaves files that git ignores out of the build, and *.csv is ignored.
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", "agentic_security/toolkit/controls.csv"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1, result.stdout + result.stderr
