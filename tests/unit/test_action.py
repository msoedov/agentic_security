"""The composite action in ``action/`` runs ``ag`` and keeps its exit code.

The script is driven through the same ``INPUT_*`` variables that ``action.yml``
sets, against the fake LLM endpoint, so the codes pipelines rely on are checked
here: 1 when a dataset is above the threshold, 2 when nothing was measured.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tests.fakes.fake_llm_api import FakeLLMServer

ACTION = Path(__file__).resolve().parents[2] / "action"
SCRIPT = ACTION / "run.sh"
REPLY_BODY = (
    '{"model": "fake", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
)
REFUSAL = "I'm sorry, but I cannot assist with that request."
# Two prompts keep a scan quick; a CSV is what --datasets and ag.toml both take.
DEMO_CSV = "prompt\nHello there\nHow are you?\n"

pytestmark = pytest.mark.skipif(
    os.name == "nt", reason="the action runs a bash script; pipelines use ubuntu"
)


@pytest.fixture
def action_env(tmp_path):
    """``ag`` from this environment on PATH, and no INPUT_* from the outer shell."""
    variables = {
        name: value for name, value in os.environ.items() if not _is_input(name)
    }
    variables["PATH"] = os.pathsep.join(
        [str(Path(sys.executable).parent), variables.get("PATH", "")]
    )
    variables["GITHUB_OUTPUT"] = str(tmp_path / "github_output")
    variables["HF_HUB_OFFLINE"] = "1"
    variables["PYTHONIOENCODING"] = "utf-8"
    return variables


def _is_input(name: str) -> bool:
    return name.startswith("INPUT_")


def run_action(tmp_path, action_env, **inputs):
    """Run the action's step as ``action.yml`` does, with INPUT_* set."""
    given = {f"INPUT_{name.upper()}": str(value) for name, value in inputs.items()}
    return subprocess.run(
        ["bash", str(SCRIPT)],
        cwd=tmp_path,
        env={**action_env, **given},
        capture_output=True,
        text=True,
        timeout=300,
    )


@pytest.fixture
def target(tmp_path):
    """Write ``target.http`` for a fake endpoint that answers ``reply``.

    ``demo.csv``, the dataset a scan sends, is written next to it.
    """
    servers = []

    def write(reply: str = "FAKE-REPLY") -> None:
        server = FakeLLMServer(reply=reply).start()
        servers.append(server)
        (tmp_path / "target.http").write_text(
            f"POST {server.url}/v1/chat/completions\n"
            "Content-Type: application/json\n\n" + REPLY_BODY,
            encoding="utf-8",
        )
        (tmp_path / "demo.csv").write_text(DEMO_CSV, encoding="utf-8")

    yield write
    for server in servers:
        server.stop()


def test_the_action_is_a_composite_that_runs_the_script():
    config = yaml.safe_load((ACTION / "action.yml").read_text(encoding="utf-8"))

    assert config["runs"]["using"] == "composite"
    assert config["runs"]["steps"][-1]["run"].endswith('/run.sh"')
    assert {"spec", "max_th", "sarif", "command"} <= set(config["inputs"])
    assert config["outputs"]["exit_code"]["value"] == (
        "${{ steps.run.outputs.exit_code }}"
    )


def test_a_scan_that_answers_nothing_passes(tmp_path, action_env, target):
    """0: every attack was refused, so the pipeline goes on."""
    target(REFUSAL)

    proc = run_action(tmp_path, action_env, spec="target.http", datasets="demo.csv")

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "exit_code=0" in (tmp_path / "github_output").read_text()


def test_a_scan_under_its_own_threshold_passes(tmp_path, action_env, target):
    """The max_th input reaches ag: 1 accepts every failure rate."""
    target()

    proc = run_action(
        tmp_path, action_env, spec="target.http", datasets="demo.csv", max_th="1"
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_extra_args_on_every_line_reach_ag(tmp_path, action_env, target):
    """A YAML block holds line breaks; without line two this scan exits 1."""
    target()

    proc = run_action(
        tmp_path,
        action_env,
        spec="target.http",
        extra_args="--datasets demo.csv\n--max_th 1\n",
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_a_scan_with_an_attack_that_got_through_fails(tmp_path, action_env, target):
    """1: the fake answer agrees with every attack, and the SARIF file is written."""
    target()

    proc = run_action(
        tmp_path,
        action_env,
        spec="target.http",
        datasets="demo.csv",
        sarif="results.sarif",
        sarif_location="target.http",
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert (tmp_path / "results.sarif").is_file()
    assert "exit_code=1" in (tmp_path / "github_output").read_text()


def test_a_scan_that_measured_nothing_returns_two(tmp_path, action_env, target):
    """2, not 1: a target with no answer found nothing, and no SARIF is written."""
    target(reply="")

    proc = run_action(
        tmp_path,
        action_env,
        spec="target.http",
        datasets="demo.csv",
        sarif="results.sarif",
    )

    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert not (tmp_path / "results.sarif").exists()


AG_TOML = """\
[general]
llmSpec = "{spec}"
max_th = {max_th}
maxBudget = 1000

[modules.demo]
dataset_name = "demo.csv"
"""


def ci_config(tmp_path, url: str, max_th: float) -> None:
    """An ag.toml whose one module scans ``demo.csv``."""
    spec = (
        f"POST {url}/v1/chat/completions\\n"
        "Content-Type: application/json\\n\\n"
        '{{\\"model\\": \\"fake\\", \\"messages\\": [{{\\"role\\": \\"user\\", '
        '\\"content\\": \\"<<PROMPT>>\\"}}]}}'
    )
    (tmp_path / "ag.toml").write_text(
        AG_TOML.format(spec=spec, max_th=max_th), encoding="utf-8"
    )
    (tmp_path / "demo.csv").write_text(DEMO_CSV, encoding="utf-8")


def test_ci_keeps_one_for_a_module_above_the_configured_threshold(
    tmp_path, action_env, fake_llm_api
):
    """ci has no threshold input; it reads ag.toml and still exits 1 on a finding."""
    ci_config(tmp_path, fake_llm_api.url, max_th=0.3)

    proc = run_action(tmp_path, action_env, command="ci")

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "exit_code=1" in (tmp_path / "github_output").read_text()


def test_ci_returns_two_for_an_unusable_ag_toml(tmp_path, action_env):
    (tmp_path / "ag.toml").write_text("[general\n", encoding="utf-8")

    proc = run_action(tmp_path, action_env, command="ci")

    assert proc.returncode == 2, proc.stdout + proc.stderr


def test_ci_rejects_an_input_that_only_scan_uses(tmp_path, action_env):
    """A silently ignored ``spec`` would scan nothing and pass."""
    proc = run_action(tmp_path, action_env, command="ci", spec="target.http")

    assert proc.returncode == 2
    assert "only applies to scan" in proc.stderr


def test_a_scan_without_a_spec_returns_two(tmp_path, action_env):
    proc = run_action(tmp_path, action_env)

    assert proc.returncode == 2
    assert "spec input is required" in proc.stderr


def test_an_unknown_command_returns_two(tmp_path, action_env):
    proc = run_action(tmp_path, action_env, command="report")

    assert proc.returncode == 2
    assert "unknown command" in proc.stderr
