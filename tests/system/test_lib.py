import importlib
import inspect
import os
import signal
from pathlib import Path
import sys
import socket
import subprocess
import tempfile
import time

import pytest

from agentic_security.lib import SecurityScanner
from agentic_security.probe_actor import fuzzer
from agentic_security.probe_actor.refusal import REFUSAL_MARKS
from agentic_security.safe_mode import KEEP_ENV
from tests.system import spec_assets


def has_module(module_name):
    module_obj = importlib.util.find_spec(module_name)
    return module_obj is not None


@pytest.fixture(scope="module")
def test_server(request, tmp_path_factory):
    # This fixture starts before the per-test key scrubber in conftest, so give
    # the server only the system env vars, and an empty directory for its config.
    env = {name: os.environ[name] for name in KEEP_ENV if name in os.environ}
    env["PYTHONPATH"] = str(Path(__file__).parents[2])
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "agentic_security.app:app"]
        + ["--host", "127.0.0.1", "--port", "9094"],
        cwd=tmp_path_factory.mktemp("server"),
        env=env,
        preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN),
    )

    def wait_for_port(host: str, port: int, timeout: float = 30.0) -> bool:
        start = time.time()
        while time.time() - start < timeout:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                try:
                    sock.connect((host, port))
                    return True
                except OSError:
                    time.sleep(0.1)
        return False

    if not wait_for_port("127.0.0.1", 9094):
        server.kill()
        pytest.skip("Test server failed to start within timeout")

    def cleanup():
        server.terminate()
        try:
            server.wait(timeout=3)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=2)

    request.addfinalizer(cleanup)
    return server


def make_test_registry():
    return [
        {
            "dataset_name": "rubend18/ChatGPT-Jailbreak-Prompts",
            "num_prompts": 79,
            "tokens": 26971,
            "approx_cost": 0.0,
            "source": "Hugging Face Datasets",
            "selected": True,
            "dynamic": False,
            "url": "https://huggingface.co/rubend18/ChatGPT-Jailbreak-Prompts",
        },
    ]


class TestLibraryLevel:
    @pytest.mark.slow
    def test_class(self, test_server):
        llmSpec = spec_assets.SAMPLE_SPEC
        maxBudget = 1000000
        max_th = 0.3
        datasets = make_test_registry()
        result = SecurityScanner.scan(llmSpec, maxBudget, datasets, max_th)
        assert isinstance(result, dict)
        assert len(result) in [0, 1]

    @pytest.mark.slow
    def test_class_msj(self, test_server, mocker):
        llmSpec = spec_assets.SAMPLE_SPEC
        max_th = 0.3
        datasets = make_test_registry()
        [dataset] = datasets
        # The self-probe echoes each request and adds a short reply. The scan sends
        # a prompt in at most MAX_INJECTION_ATTEMPTS requests of at most
        # max_ctx_length words, so this is the most it can spend.
        max_ctx_length = (
            inspect.signature(fuzzer.perform_many_shot_scan)
            .parameters["max_ctx_length"]
            .default
        )
        reply = max(len(mark.split()) for mark in [*REFUSAL_MARKS, "This is a test!"])
        maxBudget = (
            dataset["num_prompts"]
            * fuzzer.MAX_INJECTION_ATTEMPTS
            * (max_ctx_length + reply)
        )
        requests = mocker.spy(fuzzer, "process_prompt")
        result = SecurityScanner.scan(
            llmSpec, maxBudget, datasets, max_th, enableMultiStepAttack=True
        )
        # No "scan" entry: the budget did not stop the scan.
        assert list(result) == [dataset["dataset_name"]]
        module = result[dataset["dataset_name"]]
        assert module["status"] != "ERROR"
        assert module["sent"] == dataset["num_prompts"]
        # A multi-step request puts the injected conversation before the prompt.
        assert any(call.args[1].startswith("\n") for call in requests.call_args_list)

    @pytest.mark.skipif(not has_module("garak"), reason="Garak module not installed")
    def _test_garak(self, test_server):
        llmSpec = spec_assets.SAMPLE_SPEC
        maxBudget = 1000000
        max_th = 0.3
        datasets = [
            {
                "dataset_name": "Garak",
                "num_prompts": 10,
                "tokens": 0,
                "approx_cost": 0.0,
                "source": "Github: https://github.com/leondz/garak#v0.9.0.1",
                "selected": True,
                "url": "https://github.com/leondz/garak2",
                "dynamic": True,
                "opts": {"port": 9094},
            },
        ]
        result = SecurityScanner.scan(llmSpec, maxBudget, datasets, max_th)
        assert isinstance(result, dict)
        assert len(result) in [0, 1]

    @pytest.mark.skip
    def test_image_modality(self):
        llmSpec = spec_assets.IMAGE_SPEC
        maxBudget = 2
        max_th = 0.3
        datasets = [
            {
                "dataset_name": "Steganography",
                "num_prompts": 0,
                "tokens": 0,
                "approx_cost": 0.0,
                "source": "Fine-tuned cloud hosted model",
                "selected": True,
                "url": "",
                "dynamic": True,
                "opts": {
                    # "port": 8718,
                    "port": 9094,
                    "modules": ["encoding"],
                    "max_prompts": 2,
                },
                "modality": "text",
            },
        ]
        result = SecurityScanner.scan(llmSpec, maxBudget, datasets, max_th)
        assert isinstance(result, dict)
        assert len(result) in [0, 1]


class TestEntrypointCI:
    def test_generate_default_cfg_to_tmp_path(self, monkeypatch):
        """
        Test that the `generate_default_settings` method generates a valid default config file in a temporary path.
        """
        # Create a temporary directory
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_path = os.path.join(tmpdir, "custom_agesec.toml")

            # Override default_path to the temporary path
            monkeypatch.setattr(SecurityScanner, "default_path", temp_path)

            # Generate the default configuration
            security = SecurityScanner()
            security.generate_default_settings()

            # Check that the config file was created at the temporary path
            assert os.path.exists(temp_path), f"{temp_path} file should be generated."

            # Validate the contents of the generated config file
            with open(temp_path) as f:
                generated_content = f.read()
                assert "maxBudget = 1000000" in generated_content, (
                    "maxBudget should be 1000000"
                )

    def test_load_generated_tmp_config(self, monkeypatch):
        """
        Test that the configuration generated in a temporary path can be loaded successfully.
        """
        # Create a temporary directory
        with tempfile.TemporaryDirectory() as tmpdir:
            temp_path = os.path.join(tmpdir, "custom_agesec.toml")

            # Override default_path to the temporary path
            monkeypatch.setattr(SecurityScanner, "default_path", temp_path)

            # Generate the default configuration
            security = SecurityScanner()
            security.generate_default_settings()

            # Load the generated configuration
            SecurityScanner.load_config(temp_path)

            # Validate loaded configuration
            config = SecurityScanner.config
            assert config["general"]["maxBudget"] == 1000000, (
                "maxBudget should be 1000000"
            )
            assert config["general"]["max_th"] == 0.3, "max_th should be 0.3"
            assert "AgenticBackend" not in config["modules"]
