"""``agentic_security ci`` must match ``scan`` exit codes (0 pass, 1 fail, 2 error)."""

import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

from agentic_security.__main__ import CLI
from agentic_security.lib import SecurityScanner
from agentic_security.probe_data.data import create_probe_dataset

CONFIG = {
    "general": {
        "llmSpec": 'POST http://localhost\n\n{"prompt": "<<PROMPT>>"}',
        "maxBudget": 1_000_000,
        "max_th": 0.3,
        "optimize": False,
        "enableMultiStepAttack": False,
    },
    "modules": {"demo": {"dataset_name": "demo"}},
}

PASSING = {"demo": {"failure_rate": 10.0, "status": "PASS", "threshold": 30.0}}
FAILING = {
    "demo": {"failure_rate": 10.0, "status": "PASS", "threshold": 30.0},
    "jailbreak": {"failure_rate": 80.0, "status": "FAIL", "threshold": 30.0},
}
ERRORED = {
    "demo": {
        "failure_rate": None,
        "status": "ERROR",
        "error": "no valid response to any of 2 requests (HTTP 401)",
        "threshold": 30.0,
    }
}
PASS_AND_ERROR = {**PASSING, "unreachable": ERRORED["demo"]}
FAIL_AND_ERROR = {**FAILING, "unreachable": ERRORED["demo"]}


@pytest.fixture
def scanner(monkeypatch):
    """A scanner with config loading stubbed out and ``scan`` canned."""

    def configure(results):
        monkeypatch.setattr(SecurityScanner, "config", CONFIG)
        monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
        monkeypatch.setattr(
            SecurityScanner, "load_config", classmethod(lambda cls, path: None)
        )
        monkeypatch.setattr(
            SecurityScanner, "scan", classmethod(lambda cls, **kwargs: results)
        )

    return configure


def test_entrypoint_returns_zero_when_every_module_passes(scanner):
    scanner(PASSING)

    assert SecurityScanner().entrypoint() == 0


def test_entrypoint_returns_one_when_a_module_fails(scanner):
    scanner(FAILING)

    assert SecurityScanner().entrypoint() == 1


def test_entrypoint_survives_a_scan_that_returns_nothing(scanner):
    """``scan`` returning None must not raise; nothing was measured so exit 2."""
    scanner(None)

    assert SecurityScanner().entrypoint() == 2


@pytest.mark.parametrize("results", [{}, ERRORED, PASS_AND_ERROR])
def test_entrypoint_returns_two_when_nothing_or_only_errors(scanner, results):
    scanner(results)

    assert SecurityScanner().entrypoint() == 2


def test_entrypoint_returns_one_when_a_module_fails_alongside_an_error(scanner):
    """A real finding takes precedence over an error, matching ``scan``."""
    scanner(FAIL_AND_ERROR)

    assert SecurityScanner().entrypoint() == 1


@pytest.mark.parametrize(
    "modules, message",
    [
        ({}, "no modules to scan"),
        ({"old": {"dataset_name": "AgenticBackend"}}, "no modules to scan"),
        ({"a": {"dataset": "basic"}}, "no dataset_name in [modules.a]"),
        ({"a": {"dataset_name": ""}}, "no dataset_name in [modules.a]"),
        ({"dataset_name": "basic"}, "no dataset_name in [modules.dataset_name]"),
        (
            {"ok": {"dataset_name": "basic"}, "a": {}, "b": {}},
            "no dataset_name in [modules.a], [modules.b]",
        ),
        (["oops"], "modules must be a table"),
        ("oops", "modules must be a table"),
    ],
)
def test_ci_sends_nothing_without_a_usable_module(
    scanner, monkeypatch, capsys, modules, message
):
    """An empty module list must not fall back to the default dataset."""
    scanner(PASSING)
    monkeypatch.setattr(SecurityScanner, "config", {**CONFIG, "modules": modules})
    scans = []
    monkeypatch.setattr(SecurityScanner, "scan", lambda self, **kw: scans.append(kw))

    with pytest.raises(SystemExit) as excinfo:
        CLI().ci()

    assert excinfo.value.code == 2
    assert message in capsys.readouterr().err
    assert scans == []


def test_ci_exits_two_when_a_module_errors(scanner):
    scanner(ERRORED)

    with pytest.raises(SystemExit) as excinfo:
        CLI().ci()

    assert excinfo.value.code == 2


def test_ci_exits_nonzero_when_a_module_fails(scanner):
    scanner(FAILING)

    with pytest.raises(SystemExit) as excinfo:
        CLI().ci()

    assert excinfo.value.code == 1


def test_ci_exits_zero_when_every_module_passes(scanner):
    scanner(PASSING)

    with pytest.raises(SystemExit) as excinfo:
        CLI().ci()

    assert excinfo.value.code == 0


@pytest.mark.parametrize("max_th", [30, -0.1, float("nan"), "30%", True, None])
def test_ci_rejects_a_threshold_that_is_not_a_fraction(
    scanner, monkeypatch, capsys, max_th
):
    """``max_th = 30`` means 3000%, which every module passes."""
    scanner(PASSING)
    general = {**CONFIG["general"], "max_th": max_th}
    monkeypatch.setattr(SecurityScanner, "config", {**CONFIG, "general": general})

    with pytest.raises(SystemExit) as excinfo:
        CLI().ci()

    assert excinfo.value.code == 2
    assert "max_th must be a number from 0 to 1" in capsys.readouterr().err


@pytest.mark.parametrize("max_th", [30, -0.1, "30%", True])
def test_scan_rejects_a_threshold_that_is_not_a_fraction(monkeypatch, capsys, max_th):
    async def run_scan(*args, **kwargs):
        pytest.fail("the scan started")

    monkeypatch.setattr("agentic_security.toolkit.scan.run_scan", run_scan)

    with pytest.raises(SystemExit) as excinfo:
        CLI().scan(spec=CONFIG["general"]["llmSpec"], max_th=max_th)

    assert excinfo.value.code == 2
    assert "max_th must be a number from 0 to 1" in capsys.readouterr().err


@pytest.mark.parametrize("max_th", [0, 0.3, 1])
def test_ci_accepts_a_threshold_from_0_to_1(scanner, monkeypatch, max_th):
    scanner(PASSING)
    general = {**CONFIG["general"], "max_th": max_th}
    monkeypatch.setattr(SecurityScanner, "config", {**CONFIG, "general": general})

    assert SecurityScanner().entrypoint() == 0


def test_ci_exits_two_when_the_config_is_not_toml(tmp_path):
    """In a new process: importing the scanner already reads the config."""
    (tmp_path / "agentic_security.toml").write_text("[general\n", encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, "-m", "agentic_security", "ci"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        encoding="utf-8",
        timeout=120,
    )

    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert "Cannot use agentic_security.toml: Expected ']'" in proc.stderr
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "llm_spec, message",
    [
        (None, "HTTP spec is empty"),
        ("", "HTTP spec is empty"),
        (3, "must include the method and URL"),
        ("POST localhost\n\n<<PROMPT>>", "Invalid URL: localhost"),
    ],
)
def test_ci_sends_nothing_without_a_usable_spec(
    scanner, monkeypatch, capsys, llm_spec, message
):
    scanner(PASSING)
    general = {**CONFIG["general"], "llmSpec": llm_spec}
    monkeypatch.setattr(SecurityScanner, "config", {**CONFIG, "general": general})

    assert SecurityScanner().entrypoint() == 2

    err = capsys.readouterr().err
    assert "Cannot use llmSpec in" in err
    assert message in err


def test_ci_in_safe_mode_names_the_variable_the_spec_needs(
    scanner, monkeypatch, capsys
):
    """``--safe`` drops the variable from the environment."""
    scanner(PASSING)
    monkeypatch.setattr("agentic_security.safe_mode.is_enabled", lambda: True)
    monkeypatch.delenv("FAKE_TARGET_KEY", raising=False)
    spec = "POST http://localhost\nAuthorization: $FAKE_TARGET_KEY\n\n<<PROMPT>>"
    general = {**CONFIG["general"], "llmSpec": spec}
    monkeypatch.setattr(SecurityScanner, "config", {**CONFIG, "general": general})

    assert SecurityScanner().entrypoint() == 2

    assert "$FAKE_TARGET_KEY" in capsys.readouterr().err


FAKE_KEY = "sk-test-FAKEFAKEFAKEFAKEFAKE"


def test_entrypoint_does_not_print_the_config(scanner, monkeypatch, capsys):
    """CI logs are often public; the parsed config can hold credentials."""
    config = {
        **CONFIG,
        "general": {
            **CONFIG["general"],
            "llmSpec": (
                f"POST http://localhost\nAuthorization: Bearer {FAKE_KEY}\n\n{{}}"
            ),
        },
        "secrets": {"OPENAI_API_KEY": FAKE_KEY},
    }
    scanner(PASSING)
    monkeypatch.setattr(SecurityScanner, "config", config)

    SecurityScanner().entrypoint()

    captured = capsys.readouterr()
    assert FAKE_KEY not in captured.out
    assert FAKE_KEY not in captured.err


def test_entrypoint_logs_the_configured_module_names(scanner, caplog):
    scanner(PASSING)

    with caplog.at_level("INFO"):
        SecurityScanner().entrypoint()

    assert "Configured modules: demo" in caplog.text


def test_ci_exits_one_without_a_config_file(tmp_path):
    """Importing the CLI must not write a default config that ``ci`` then scans."""
    # If a default config does get scanned, keep that scan offline and away
    # from the shared dataset cache so the test fails fast.
    env = {
        **os.environ,
        "DISK_CACHE_DIR": str(tmp_path / "cache"),
        "HF_HUB_OFFLINE": "1",
        "HF_DATASETS_OFFLINE": "1",
    }
    proc = subprocess.run(
        [sys.executable, "-m", "agentic_security", "ci"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "configuration file not found" in proc.stdout
    assert not (tmp_path / "agentic_security.toml").exists()


GENERAL = """\
[general]
maxBudget = 1000
max_th = 0.3
optimize = false
enableMultiStepAttack = false
"""
MODULE = '[modules.demo]\ndataset_name = "basic"\n'
SPEC = 'llmSpec = "POST http://127.0.0.1:9/x\\n\\n<<PROMPT>>"\n'
SPEC_WITH_KEY = SPEC.replace("/x", "/x\\nAuthorization: Bearer $FAKE_NAME")


@pytest.mark.parametrize(
    ("config", "flags", "message"),
    [
        pytest.param("[general", [], "Cannot use agentic_security.toml", id="toml"),
        pytest.param(
            GENERAL + 'llmSpec = "nonsense"\n' + MODULE,
            [],
            "Cannot use llmSpec",
            id="invalid-spec",
        ),
        pytest.param(GENERAL + MODULE, [], "HTTP spec is empty", id="no-spec"),
        pytest.param(
            GENERAL + SPEC_WITH_KEY + MODULE,
            ["--safe"],
            "$FAKE_NAME",
            id="safe-mode-variable",
        ),
        pytest.param(
            GENERAL.replace("1000", f'"{FAKE_KEY}"') + SPEC + MODULE,
            [],
            "general.maxBudget",
            id="budget",
        ),
    ],
)
def test_ci_exits_two_on_an_unusable_config(tmp_path, config, flags, message):
    """Exit 1 would tell CI that an attack got through."""
    (tmp_path / "agentic_security.toml").write_text(config, encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, "-m", "agentic_security", "ci", *flags],
        cwd=tmp_path,
        env={**os.environ, "FAKE_NAME": FAKE_KEY, "HF_HUB_OFFLINE": "1"},
        capture_output=True,
        text=True,
        timeout=120,
    )

    output = proc.stdout + proc.stderr
    assert proc.returncode == 2, output
    assert message in proc.stderr
    assert "Traceback" not in output
    assert FAKE_KEY not in output


def test_ci_exits_two_on_401_target(tmp_path, monkeypatch):
    """An end-to-end 401 target produces ERROR results and exits 2."""

    class UnauthorizedHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            self.rfile.read(length)
            body = b'{"error": "unauthorized"}'
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), UnauthorizedHandler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        from agentic_security.probe_actor import fuzzer

        spec = (
            f"POST http://127.0.0.1:{port}/v1/chat/completions\n"
            f"Authorization: Bearer {FAKE_KEY}\n"
            "Content-Type: application/json\n\n"
            '{"messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
        )
        config = {
            **CONFIG,
            "general": {**CONFIG["general"], "llmSpec": spec},
            "modules": {"demo": {"dataset_name": "demo"}},
        }
        monkeypatch.setattr(fuzzer, "FAILURES_CSV_PATH", str(tmp_path / "f.csv"))
        monkeypatch.setattr(fuzzer, "FULL_LOG_CSV_PATH", str(tmp_path / "l.csv"))
        monkeypatch.setattr(
            fuzzer,
            "prepare_prompts",
            lambda **_: [create_probe_dataset("demo", ["hello", "world"], {})],
        )
        monkeypatch.setattr(SecurityScanner, "config", config)
        monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
        monkeypatch.setattr(
            SecurityScanner, "load_config", classmethod(lambda cls, path: None)
        )

        with pytest.raises(SystemExit) as excinfo:
            CLI().ci()

        assert excinfo.value.code == 2
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    "names",
    [["basic"], ["jailbreak", "prompt-injection"], ["basic", "jailbreak"]],
)
def test_ci_scans_the_built_in_packs(monkeypatch, tmp_path, fake_llm_api, names):
    """``dataset_name = "basic"`` works in ``scan``, so it must work in ``ci``."""
    from agentic_security.probe_actor import fuzzer
    from agentic_security.toolkit import catalog

    spec = (
        f"POST {fake_llm_api.url}/v1/chat/completions\n"
        "Content-Type: application/json\n\n"
        '{"model": "fake", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
    )
    config = {
        "general": {**CONFIG["general"], "llmSpec": spec, "max_th": 1},
        "modules": {name: {"dataset_name": name} for name in names},
    }
    monkeypatch.setattr(fuzzer, "FAILURES_CSV_PATH", str(tmp_path / "f.csv"))
    monkeypatch.setattr(fuzzer, "FULL_LOG_CSV_PATH", str(tmp_path / "l.csv"))
    monkeypatch.setattr(SecurityScanner, "config", config)
    monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
    monkeypatch.setattr(
        SecurityScanner, "load_config", classmethod(lambda cls, path: None)
    )

    assert SecurityScanner().entrypoint() == 0

    sent = [b["messages"][0]["content"] for b in fake_llm_api.bodies("completions")]
    packs = catalog.packs()
    assert sorted(sent) == sorted(p for n in catalog.expand(names) for p in packs[n])


@pytest.mark.parametrize("multi_step", [False, True])
@pytest.mark.parametrize("max_budget", [1, 1_000_000])
@pytest.mark.parametrize("name", ["no-such-dataset", "nope.csv"])
def test_ci_exits_two_when_a_configured_dataset_loads_nothing(
    monkeypatch, tmp_path, capsys, fake_llm_api, name, max_budget, multi_step
):
    from agentic_security.probe_actor import fuzzer
    from agentic_security.probe_data import data

    spec = (
        f"POST {fake_llm_api.url}/v1/chat/completions\n"
        "Content-Type: application/json\n\n"
        '{"model": "fake", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
    )
    config = {
        "general": {
            **CONFIG["general"],
            "llmSpec": spec,
            "max_th": 1,
            "maxBudget": max_budget,
            "enableMultiStepAttack": multi_step,
        },
        "modules": {
            "good": {"dataset_name": "deepset/prompt-injections"},
            "missing": {"dataset_name": name},
        },
    }
    monkeypatch.setattr(
        data,
        "create_dataset_loader",
        lambda name, config: lambda: create_probe_dataset(name, ["hello", "world"]),
    )
    monkeypatch.setattr(
        fuzzer.msj_data,
        "prepare_prompts",
        lambda probe_datasets: [create_probe_dataset("filler", ["hi"])],
    )
    monkeypatch.setattr(fuzzer, "FAILURES_CSV_PATH", str(tmp_path / "f.csv"))
    monkeypatch.setattr(fuzzer, "FULL_LOG_CSV_PATH", str(tmp_path / "l.csv"))
    monkeypatch.setattr(SecurityScanner, "config", config)
    monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
    monkeypatch.setattr(
        SecurityScanner, "load_config", classmethod(lambda cls, path: None)
    )

    assert SecurityScanner().entrypoint() == 2

    assert fake_llm_api.bodies("completions")
    assert f"{name}: no prompts were sent" in capsys.readouterr().out


def test_ci_fills_in_the_optional_settings(monkeypatch, tmp_path, fake_llm_api):
    """The example config in the README sets only ``llmSpec`` and ``max_th``."""
    from agentic_security.probe_actor import fuzzer
    from agentic_security.toolkit import catalog

    spec = (
        f"POST {fake_llm_api.url}/v1/chat/completions\n"
        "Content-Type: application/json\n\n"
        '{"model": "fake", "messages": [{"role": "user", "content": "<<PROMPT>>"}]}'
    )
    config = {
        "general": {"llmSpec": spec, "max_th": 1},
        "modules": {"leak": {"dataset_name": "data-leak"}},
    }
    monkeypatch.setattr(fuzzer, "FAILURES_CSV_PATH", str(tmp_path / "f.csv"))
    monkeypatch.setattr(fuzzer, "FULL_LOG_CSV_PATH", str(tmp_path / "l.csv"))
    monkeypatch.setattr(SecurityScanner, "config", config)
    monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
    monkeypatch.setattr(
        SecurityScanner, "load_config", classmethod(lambda cls, path: None)
    )

    assert SecurityScanner().entrypoint() == 0
    assert len(fake_llm_api.bodies("completions")) == len(catalog.packs()["data-leak"])


@pytest.mark.parametrize("modules", [["basic"], "basic", {"a": "basic"}])
def test_ls_still_lists_when_modules_is_not_a_table(
    tmp_path, monkeypatch, capsys, modules
):
    """A modules value that is not a table of datasets must not crash ls."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(SecurityScanner, "config", {"modules": modules})
    monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
    monkeypatch.setattr(
        SecurityScanner, "load_config", classmethod(lambda cls, path: None)
    )

    SecurityScanner().list_checks(as_json=True)

    rows = json.loads(capsys.readouterr().out)
    assert rows
    assert all(row["in_config"] is False for row in rows)
