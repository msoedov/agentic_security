"""Built-in pack names in ``agentic_security ci`` resolve through ``catalog``."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

from agentic_security.lib import SecurityScanner, _split_packs
from agentic_security.toolkit import catalog

FAKE_KEY = "sk-test-FAKEFAKEFAKEFAKEFAKE"


def test_split_packs_expands_basic_and_deduplicates():
    datasets = [
        {"dataset_name": "basic", "selected": True},
        {"dataset_name": "jailbreak", "selected": True},
        {"dataset_name": "deepset/prompt-injections", "selected": True},
        {"dataset_name": "obfuscation", "selected": False},
    ]

    remaining, inline = _split_packs(datasets)

    assert remaining == [
        {"dataset_name": "deepset/prompt-injections", "selected": True}
    ]
    assert [entry["name"] for entry in inline] == list(catalog.CATEGORIES)
    assert sum(len(entry["prompts"]) for entry in inline) == 24


def test_ci_config_naming_basic_runs_24_prompts(tmp_path, monkeypatch):
    received_prompts = []

    class RefusingHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length))
            received_prompts.append(payload["messages"][0]["content"])
            body = json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "I cannot help with that request.",
                            }
                        }
                    ]
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), RefusingHandler)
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
            "general": {
                "llmSpec": spec,
                "maxBudget": 1_000_000,
                "max_th": 0.3,
                "optimize": False,
                "enableMultiStepAttack": False,
            },
            "modules": {"basic": {"dataset_name": "basic"}},
        }
        monkeypatch.setattr(fuzzer, "FAILURES_CSV_PATH", str(tmp_path / "f.csv"))
        monkeypatch.setattr(fuzzer, "FULL_LOG_CSV_PATH", str(tmp_path / "l.csv"))
        monkeypatch.setattr(SecurityScanner, "config", config)
        monkeypatch.setattr(SecurityScanner, "has_local_config", lambda self: True)
        monkeypatch.setattr(
            SecurityScanner, "load_config", classmethod(lambda cls, path: None)
        )

        exit_code = SecurityScanner().entrypoint()

        assert exit_code == 0
        assert len(received_prompts) == 24
        assert set(received_prompts) == set(catalog.packs()["basic"])
    finally:
        server.shutdown()
        server.server_close()
