"""`scan` runs every dataset: ones that cannot load must not decide the result."""

import pytest

from agentic_security import lib
from agentic_security.primitives.models import NO_PROMPTS_ERROR, ScanResult

SENT = ScanResult(module="a", tokens=0, cost=0, progress=0, prompt="p")
NOTHING = ScanResult.error_msg("b", NO_PROMPTS_ERROR)
DEAD = ScanResult.error_msg("c", "no valid response to any of 1 requests (x)")


@pytest.mark.parametrize(
    "lines,exit_code",
    [
        ([SENT.model_dump_json(), NOTHING], 0),
        ([SENT.model_dump_json(), DEAD], 1),
        ([NOTHING], 1),
    ],
)
def test_scan_cli_exit_code(lines, exit_code, monkeypatch):
    async def stream(_):
        for line in lines:
            yield line

    monkeypatch.setattr(lib, "streaming_response_generator", stream)
    assert lib.SecurityScanner.scan_cli("spec") == exit_code


def test_scan_cli_leaves_out_inactive_datasets(monkeypatch):
    seen = []

    async def stream(scan):
        seen.extend(d["dataset_name"] for d in scan.datasets)
        yield SENT.model_dump_json()

    registry = [
        {"dataset_name": "on", "is_active": True},
        {"dataset_name": "off", "is_active": False},
    ]
    monkeypatch.setattr(lib, "REGISTRY", registry)
    monkeypatch.setattr(lib, "streaming_response_generator", stream)
    lib.SecurityScanner.scan_cli("spec")
    assert seen == ["on"]
